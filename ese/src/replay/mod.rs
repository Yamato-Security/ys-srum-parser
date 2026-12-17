// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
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
//
// Portions derived from Microsoft's Extensible Storage Engine,
// https://github.com/microsoft/Extensible-Storage-Engine, Copyright (c) Microsoft Corporation,
// MIT License (LICENSE-MIT-ESE).

//! Soft recovery in memory: the committed changes still only in the
//! transaction logs are redone on copies of the pages they change, then
//! the transactions that never committed are rolled back, as ESE's own
//! recovery (`logredo.cxx`, `bt.cxx`, `node.cxx`, `cpage.cxx`, `space.cxx`,
//! `ver.cxx`) does it. The database file is never written: changed pages
//! live in an overlay the reader consults before the file.
//!
//! Every log record ESE would replay is either replayed or stops the
//! replay with the reason; nothing is skipped silently.

mod engine;
mod merge;
pub(crate) mod node;
pub(crate) mod page;
mod split;

use std::collections::BTreeMap;

pub(crate) use engine::replay;

use crate::log::{LogPosition, Timestamp};

/// Limits on a replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayOptions {
    /// The most bytes of changed pages to hold (default 1 GiB); a replay
    /// that needs more is refused.
    pub max_overlay_bytes: usize,
    /// The most log records to replay (default 50 million).
    pub max_records: u64,
}

impl Default for ReplayOptions {
    fn default() -> Self {
        Self {
            max_overlay_bytes: 1 << 30,
            max_records: 50_000_000,
        }
    }
}

/// How a replay ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayOutcome {
    /// Every log record from the start position to the end of the logs was
    /// replayed, and the transactions left open were rolled back: the
    /// database reads as `esentutl /r` would leave it.
    Applied,
    /// Nothing to replay: the database was shut down cleanly (or its logs
    /// hold nothing after its last consistent point).
    NotNeeded(String),
    /// The logs can't be replayed safely; the database reads as the file
    /// is, its committed changes still only in the logs missing.
    Refused(String),
}

/// A transaction left open at the end of the logs, rolled back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolledBack {
    /// The session that ran it.
    pub procid: u16,
    /// When it began (`TRX`).
    pub trx_begin0: u32,
    /// Where it began, if within the logs replayed.
    pub began_at: Option<LogPosition>,
    /// Changes undone.
    pub operations: usize,
}

/// What a replay did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    /// How it ended.
    pub outcome: ReplayOutcome,
    /// Where replay started (the checkpoint, or the database's oldest
    /// required log generation).
    pub start: Option<LogPosition>,
    /// The position after the last record replayed.
    pub end: Option<LogPosition>,
    /// The first and last log generations replayed.
    pub generations: Option<(u32, u32)>,
    /// The time of the first and of the last log segment replayed.
    pub first_time: Option<Timestamp>,
    /// See `first_time`.
    pub last_time: Option<Timestamp>,
    /// Log records read from the start position.
    pub records: u64,
    /// Page changes redone (the page was older than the record).
    pub redone: u64,
    /// Page changes already in the database file (the page was newer).
    pub already_applied: u64,
    /// Transactions committed in the logs replayed.
    pub committed: u64,
    /// Transactions left open at the end of the logs (or at a restart of the
    /// engine within them), rolled back.
    pub rolled_back: Vec<RolledBack>,
    /// Pages changed in memory.
    pub pages_changed: usize,
    /// Remarks: log files left out, a start moved earlier, and the like.
    pub notes: Vec<String>,
}

impl ReplayReport {
    pub(crate) fn new(outcome: ReplayOutcome) -> Self {
        Self {
            outcome,
            start: None,
            end: None,
            generations: None,
            first_time: None,
            last_time: None,
            records: 0,
            redone: 0,
            already_applied: 0,
            committed: 0,
            rolled_back: Vec::new(),
            pages_changed: 0,
            notes: Vec::new(),
        }
    }

    /// Whether the logs were applied.
    #[must_use]
    pub fn applied(&self) -> bool {
        self.outcome == ReplayOutcome::Applied
    }
}

impl std::fmt::Display for ReplayReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.outcome {
            ReplayOutcome::Applied => {
                write!(f, "transaction logs replayed")?;
                if let Some((first, last)) = self.generations {
                    write!(f, ": generations {first:#X} to {last:#X}")?;
                }
                if let (Some(first), Some(last)) = (self.first_time, self.last_time) {
                    write!(f, " ({first} to {last})")?;
                }
                write!(
                    f,
                    ", {} records, {} page changes redone ({} already in the file), {} \
                     transactions committed, {} rolled back, {} pages changed",
                    self.records,
                    self.redone,
                    self.already_applied,
                    self.committed,
                    self.rolled_back.len(),
                    self.pages_changed
                )
            }
            ReplayOutcome::NotNeeded(why) => write!(f, "no log replay needed: {why}"),
            ReplayOutcome::Refused(why) => write!(f, "log replay refused: {why}"),
        }
    }
}

/// The pages a replay changed, by number, checksums set.
pub(crate) type Overlay = BTreeMap<u32, Vec<u8>>;

/// Header field offsets updated in a recovered copy.
const HEADER_DBTIME: usize = 16;
const HEADER_STATE: usize = 52;
const HEADER_CONSISTENT_POSITION: usize = 56;
const HEADER_CONSISTENT_TIME: usize = 64;
const HEADER_GEN_MIN_REQUIRED: usize = 296;
const HEADER_GEN_MAX_REQUIRED: usize = 300;
const HEADER_GEN_MAX_COMMITTED: usize = 416;
/// `JET_dbstateCleanShutdown`.
const STATE_CLEAN_SHUTDOWN: u32 = 3;

/// The database file with the overlay's pages and a header (and its shadow)
/// marking it shut down cleanly at the end of the logs replayed.
pub(crate) fn recovered_file(
    file: &[u8],
    header: &crate::Header,
    overlay: &Overlay,
    report: &ReplayReport,
) -> Vec<u8> {
    let page_size = header.page_size as usize;
    let mut copy = file.to_vec();
    let mut dbtime = header.database_time;
    for (&pgno, page) in overlay {
        let start = (pgno as usize + 1) * page_size;
        if copy.len() < start + page_size {
            copy.resize(start + page_size, 0);
        }
        copy[start..start + page_size].copy_from_slice(page);
        if let Some(time) = crate::bytes::u64_at(page, 8) {
            dbtime = dbtime.max(time);
        }
    }
    for copy_at in [0, page_size] {
        let Some(page) = copy.get_mut(copy_at..copy_at + page_size) else {
            continue;
        };
        if crate::bytes::u32_at(page, 4) != Some(crate::header::SIGNATURE) {
            continue;
        }
        page[HEADER_DBTIME..HEADER_DBTIME + 8].copy_from_slice(&dbtime.to_le_bytes());
        page[HEADER_STATE..HEADER_STATE + 4].copy_from_slice(&STATE_CLEAN_SHUTDOWN.to_le_bytes());
        let end = report.end.unwrap_or_default();
        page[HEADER_CONSISTENT_POSITION..HEADER_CONSISTENT_POSITION + 2]
            .copy_from_slice(&end.offset.to_le_bytes());
        page[HEADER_CONSISTENT_POSITION + 2..HEADER_CONSISTENT_POSITION + 4]
            .copy_from_slice(&end.sector.to_le_bytes());
        page[HEADER_CONSISTENT_POSITION + 4..HEADER_CONSISTENT_POSITION + 8]
            .copy_from_slice(&end.generation.to_le_bytes());
        if let Some(time) = report.last_time {
            page[HEADER_CONSISTENT_TIME..HEADER_CONSISTENT_TIME + 8]
                .copy_from_slice(&time.to_raw());
        }
        for at in [
            HEADER_GEN_MIN_REQUIRED,
            HEADER_GEN_MAX_REQUIRED,
            HEADER_GEN_MAX_COMMITTED,
        ] {
            page[at..at + 4].fill(0);
        }
        let sum = crate::checksum::header(page);
        page[..4].copy_from_slice(&sum.to_le_bytes());
    }
    copy
}
