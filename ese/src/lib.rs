// Copyright (C) 2026 Shirofune Security Co., Ltd.
// Copyright (c) 2026 Cyber Experts
//
// This file is changed from Sootmark/ese (https://github.com/Sootmark/ese), whose code is under the
// MIT License or the Apache License 2.0 (LICENSE-MIT, LICENSE-APACHE).
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of this
// file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent versions as
// allowed by the RPL, and You may not copy or use this file in either source code or executable
// form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT WARRANTY
// OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH WARRANTIES,
// INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing rights
// and limitations under the RPL.

//! Microsoft ESE ("JET Blue") database files, read without ESE: the
//! System Resource Usage Monitor (`SRUDB.dat`), Internet Explorer and Edge
//! `WebCacheV01.dat`, Windows Search `Windows.edb`, Active Directory
//! `ntds.dit`, File History catalogs and the rest. Read from Joachim Metz's
//! [format documentation] and Microsoft's [MS-XCA] for compressed values.
//!
//! Read-only and dependency-free, for evidence: nothing is written, and the
//! file is borrowed, not copied. A dirty database's transaction logs can be
//! replayed in memory ([`Database::open_with_logs`], [`log`]), as Windows'
//! soft recovery would, the pages they change kept in an overlay.
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let file = std::fs::read("SRUDB.dat")?;
//! let db = ese::Database::open(&file)?;
//! for table in &db.tables {
//!     println!("{} (root page {}): {:?}", table.name, table.root_page, table.column_names());
//! }
//! let table = db.table("SruDbIdMapTable").ok_or("no such table")?;
//! let mut rows = db.rows("SruDbIdMapTable")?;
//! for row in &mut rows {
//!     println!("{:?} {:?}", row.get(table, "IdIndex"), row.get(table, "IdBlob"));
//! }
//! for problem in db.problems.iter().chain(rows.problems()) {
//!     eprintln!("{problem}");
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Damage is reported, never a panic: only a file that isn't an ESE
//! database, or whose header can't be used, is an error. Checksum
//! mismatches, a dirty shutdown, pages out of range or past the end of a
//! truncated file, cycles and cross-links between trees, records, values
//! and long values that don't fit are listed in `problems` and skipped.
//! Every page is visited at most once per walk, so every walk ends and
//! memory stays proportional to the input.
//!
//! [format documentation]: https://github.com/libyal/libesedb/blob/main/documentation/Extensible%20Storage%20Engine%20(ESE)%20Database%20File%20(EDB)%20format.asciidoc
//! [MS-XCA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/

mod btree;
mod bytes;
mod catalog;
mod checksum;
mod compression;
mod header;
pub mod log;
mod long_value;
mod lz4;
mod page;
mod pager;
mod record;
mod replay;
mod rows;
mod schema;
mod text;
mod value;
mod xpress;

pub use header::{DatabaseState, FileType, Header, LogTime};
pub use log::LogSet;
pub use replay::{ReplayOptions, ReplayOutcome, ReplayReport, RolledBack};
pub use rows::{ROW_LONG_VALUE_LIMIT, Row, Rows};
pub use schema::{Column, ColumnKind, ColumnType, Index, Table};
pub use value::{Value, ValueState};

use pager::Pages;

/// A leaf entry of a B+-tree: its whole key and its data
/// ([`Database::tree_entries`]).
pub type TreeEntry = (Vec<u8>, Vec<u8>);

/// This crate's version, for records of what parsed them.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Why a database, or a table in it, can't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Shorter than the 668-byte header (this many bytes).
    TooShort(usize),
    /// No ESE signature, in the header or its shadow copy.
    NotEse,
    /// A page size other than 2, 4, 8, 16 or 32 KiB.
    PageSize(u32),
    /// An ESE file that holds no database (a streaming file).
    NotADatabase(FileType),
    /// No table of this name.
    NoSuchTable(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort(size) => write!(f, "{size} bytes, too short for an ESE header"),
            Self::NotEse => f.write_str("not an ESE database (no signature)"),
            Self::PageSize(size) => write!(f, "invalid page size {size}"),
            Self::NotADatabase(kind) => write!(f, "an ESE file of type {kind:?}, not a database"),
            Self::NoSuchTable(name) => write!(f, "no table named {name}"),
        }
    }
}

impl std::error::Error for Error {}

/// An open database: its header and catalog, read on opening; rows are
/// read on demand.
pub struct Database<'a> {
    /// The file header.
    pub header: Header,
    /// The tables the catalog defines, in catalog order (by object
    /// identifier), the catalog itself (`MSysObjects`) first.
    pub tables: Vec<Table>,
    /// Damage met opening the database and reading its catalog, and why a
    /// log replay was refused.
    pub problems: Vec<String>,
    /// What the transaction log replay did, when the database was opened
    /// with its logs ([`Database::open_with_logs`]).
    pub replay: Option<ReplayReport>,
    pages: Pages<'a>,
}

impl<'a> Database<'a> {
    /// Open a database file.
    ///
    /// # Errors
    /// When it isn't an ESE database or its header can't be used.
    pub fn open(file: &'a [u8]) -> Result<Self, Error> {
        let mut problems = Vec::new();
        let header = Header::parse(file, &mut problems)?;
        let pages = Pages::new(file, &header);
        let trailing = pages.trailing_bytes();
        if trailing > 0 {
            problems.push(format!("{trailing} bytes after the last whole page"));
        }
        let (tables, catalog_problems) = catalog::read(&pages);
        problems.extend(catalog_problems);
        Ok(Self {
            header,
            tables,
            problems,
            replay: None,
            pages,
        })
    }

    /// Open a database file with its transaction logs and checkpoint file,
    /// replaying in memory the changes of committed transactions still only
    /// in the logs and rolling back those never committed, as Windows' soft
    /// recovery (`esentutl /r`) would on a copy. The file and the logs are
    /// only read.
    ///
    /// Replay is refused, with the reason in the report, when the logs
    /// don't belong to the database, a log generation it needs is missing,
    /// a log is damaged, a record isn't supported or a page isn't as the
    /// logs expect; the database then reads as the file is, as with
    /// [`Database::open`]. A database shut down cleanly needs no replay.
    ///
    /// # Errors
    /// When it isn't an ESE database or its header can't be used.
    pub fn open_with_logs(file: &'a [u8], logs: &LogSet<'_>) -> Result<Self, Error> {
        Self::open_with_logs_and_options(file, logs, &ReplayOptions::default())
    }

    /// [`Database::open_with_logs`] with limits on the replay.
    ///
    /// # Errors
    /// When it isn't an ESE database or its header can't be used.
    pub fn open_with_logs_and_options(
        file: &'a [u8],
        logs: &LogSet<'_>,
        options: &ReplayOptions,
    ) -> Result<Self, Error> {
        let mut problems = Vec::new();
        let header = Header::parse(file, &mut problems)?;
        let (report, overlay) = replay::replay(file, &header, logs, options);
        let mut pages = Pages::new(file, &header);
        let trailing = pages.trailing_bytes();
        if trailing > 0 {
            problems.push(format!("{trailing} bytes after the last whole page"));
        }
        if let Some(overlay) = overlay {
            pages.set_overlay(overlay);
            // The dirty state is answered by the replay.
            problems.retain(|problem| !problem.starts_with("dirty shutdown"));
        }
        // A refused replay leaves changes missing: a problem, besides the
        // dirty state. What an applied replay did is in `replay`.
        if matches!(report.outcome, ReplayOutcome::Refused(_)) {
            problems.push(report.to_string());
        }
        let (tables, catalog_problems) = catalog::read(&pages);
        problems.extend(catalog_problems);
        Ok(Self {
            header,
            tables,
            problems,
            replay: Some(report),
            pages,
        })
    }

    /// The live entries of the leaves of the B+-tree whose root is page
    /// `root` (a table's, an index's or a long value tree's), in key order,
    /// as (whole key, data), and the damage met. Deleted entries are left
    /// out. For checking a replay against a recovered copy, and debugging.
    #[must_use]
    pub fn tree_entries(&self, root: u32) -> (Vec<TreeEntry>, Vec<String>) {
        let mut cursor = btree::Cursor::new(&self.pages, root);
        let entries = cursor
            .by_ref()
            .map(|entry| (entry.node.key(), entry.node.data.to_vec()))
            .collect();
        (entries, cursor.problems)
    }

    /// A copy of the database file with the pages the log replay changed,
    /// its header marked as shut down cleanly: what `esentutl /r` leaves,
    /// for tools that read only consistent databases. `None` when no
    /// replay was applied.
    #[must_use]
    pub fn recovered_file(&self) -> Option<Vec<u8>> {
        let report = self.replay.as_ref().filter(|report| report.applied())?;
        let overlay = self.pages.overlay()?;
        Some(replay::recovered_file(
            self.pages.file(),
            &self.header,
            overlay,
            report,
        ))
    }

    /// Whether changes still only in the transaction logs may be missing:
    /// the database was left in a dirty shutdown and its logs were not
    /// replayed.
    #[must_use]
    pub fn dirty(&self) -> bool {
        self.header.state == DatabaseState::DirtyShutdown
            && !self.replay.as_ref().is_some_and(ReplayReport::applied)
    }

    /// Pages in the file after the header and its shadow.
    #[must_use]
    pub fn page_count(&self) -> u32 {
        self.pages.count()
    }

    /// The table named `name` (ignoring ASCII case, as ESE does).
    #[must_use]
    pub fn table(&self, name: &str) -> Option<&Table> {
        self.tables
            .iter()
            .find(|table| table.name.eq_ignore_ascii_case(name))
    }

    /// The rows of table `name`, in key order, read as the iterator
    /// advances.
    ///
    /// # Errors
    /// When there is no such table.
    pub fn rows(&self, name: &str) -> Result<Rows<'_>, Error> {
        let table = self
            .table(name)
            .ok_or_else(|| Error::NoSuchTable(name.to_owned()))?;
        Ok(Rows::new(&self.pages, table))
    }
}
