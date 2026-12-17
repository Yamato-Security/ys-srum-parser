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

//! The replay itself, following ESE's `ErrLGRRedo`: choose where to start,
//! check the logs fit together and belong to the database, then for each
//! record from the start position do what `ErrLGRIRedoOperations` and
//! `ErrLGRIRedoOperation` do, then roll back what never committed.
//!
//! A page change is redone when the record's database time is newer than
//! the page's (`FLGNeedRedoCheckDbtimeBefore`); the page must then be
//! exactly at the record's time before, else changes are missing and the
//! replay stops. Sessions start being replayed at their first transaction
//! begun from level 0 after the start position (`FAfterFirstBT`). Splits and
//! merges are logged as several records between `MacroBegin` and
//! `MacroCommit` and replayed together at the commit. Versioned changes are
//! kept (as ESE's version store does) until their transaction commits, so
//! that the transactions still open at the end can be undone.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::node::{self, Bookmark, Kdf};
use super::page::{
    PAGE_EMPTY, PAGE_LEAF, PAGE_NEW_CHECKSUM_FORMAT, PAGE_PARENT_OF_LEAF, PAGE_PRE_INIT, PAGE_ROOT,
    PAGE_SPACE_TREE, PageBuf,
};
use super::{Overlay, ReplayOptions, ReplayOutcome, ReplayReport, RolledBack};
use crate::header::{DatabaseState, Header};
use crate::log::record::{NodeFields, PageFields};
use crate::log::{Checkpoint, LogFile, LogPosition, LogSet, RecordKind, RecordType, Timestamp};

/// A failure that stops the replay, with its reason.
pub(crate) type Step<T> = Result<T, String>;

/// Version store operations (`oper*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Oper {
    Insert,
    Replace,
    FlagDelete,
    Delta,
    Delta64,
}

impl Oper {
    fn from_raw(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::Insert),
            2 => Some(Self::Replace),
            3 => Some(Self::FlagDelete),
            4 => Some(Self::Delta),
            9 => Some(Self::Delta64),
            _ => None,
        }
    }
}

/// A version store entry (`RCE`): what undoing a change needs.
#[derive(Debug, Clone)]
pub(crate) struct Rce {
    pub(crate) rceid: u32,
    pub(crate) level: u8,
    pub(crate) oper: Oper,
    pub(crate) pgno_fdp: u32,
    pub(crate) unique: bool,
    pub(crate) bookmark: Bookmark,
    /// The data before a replace.
    pub(crate) before: Vec<u8>,
    /// An escrow update's delta and offset.
    pub(crate) delta: i64,
    pub(crate) offset: u16,
}

/// A session of the logged instance (`PIB`), by `PROCID`.
#[derive(Debug, Default)]
pub(crate) struct Session {
    pub(crate) level: u8,
    /// Whether its first transaction from level 0 after the start was seen.
    pub(crate) after_first_bt: bool,
    pub(crate) trx_begin0: u32,
    pub(crate) began_at: Option<LogPosition>,
    /// Multi-page operations under way, by database time, with their
    /// records.
    pub(crate) macros: HashMap<u64, Vec<Vec<u8>>>,
    pub(crate) rces: Vec<Rce>,
    /// Versioned changes not redone (the page was newer), waiting for the
    /// before image an `UndoInfo` record brings.
    pub(crate) deferred: HashSet<u32>,
}

/// The replay's state.
pub(crate) struct Engine<'f> {
    file: &'f [u8],
    pub(crate) page_size: usize,
    file_pages: u32,
    /// Pages the database has, grown by `ExtendDb`.
    pages_extent: u32,
    pub(crate) reserved_tag_format: bool,
    pub(crate) overlay: BTreeMap<u32, PageBuf>,
    max_overlay_bytes: usize,
    header: &'f Header,
    /// The database's number in the log stream, while attached.
    pub(crate) dbid: Option<u8>,
    /// An ESE instance can share its log stream across multiple databases.
    /// Retain the match even when this database is detached later.
    matched_database: bool,
    pub(crate) sessions: BTreeMap<u16, Session>,
    /// Whether the database may hold pages flushed from later log records
    /// (the generation replayed is at most `lGenMaxRequired`).
    pub(crate) future_logs: bool,
    pub(crate) position: LogPosition,
    pub(crate) report: ReplayReport,
}

/// `fDIRNoVersion` is set when the record isn't versioned.
fn versioned(page: &PageFields) -> bool {
    page.versioned()
}

impl<'f> Engine<'f> {
    fn new(file: &'f [u8], header: &'f Header, options: &ReplayOptions) -> Self {
        let page_size = header.page_size as usize;
        let file_pages =
            u32::try_from((file.len() / page_size).saturating_sub(2)).unwrap_or(u32::MAX);
        Self {
            file,
            page_size,
            file_pages,
            pages_extent: file_pages,
            // JET_efvReservedTags: format 0x620 update 270.560.
            reserved_tag_format: (header.format_revision, header.format_update_minor) >= (270, 560),
            overlay: BTreeMap::new(),
            max_overlay_bytes: options.max_overlay_bytes,
            header,
            dbid: None,
            matched_database: false,
            sessions: BTreeMap::new(),
            future_logs: true,
            position: LogPosition::default(),
            report: ReplayReport::new(ReplayOutcome::Applied),
        }
    }

    // ---- pages ------------------------------------------------------

    /// Page `pgno` as it stands, or `None` when it was never initialised
    /// (zero-filled or past the end of the file).
    pub(crate) fn read(&self, pgno: u32) -> Step<Option<PageBuf>> {
        if let Some(page) = self.overlay.get(&pgno) {
            return Ok(Some(page.clone()));
        }
        if pgno == 0 || pgno > self.pages_extent.max(self.file_pages) {
            return Err(format!("page {pgno} is outside the database"));
        }
        if pgno > self.file_pages {
            return Ok(None);
        }
        let start = (pgno as usize + 1) * self.page_size;
        let bytes = self
            .file
            .get(start..start + self.page_size)
            .ok_or_else(|| format!("page {pgno} is past the end of the file"))?;
        if bytes.iter().all(|&byte| byte == 0) {
            return Ok(None);
        }
        if let Some(problem) = crate::checksum::verify_page(bytes, pgno, self.page_size >= 16384) {
            return Err(format!(
                "{problem}: ESE stops recovery on a page that fails its checksum"
            ));
        }
        Ok(Some(PageBuf::new(pgno, bytes, self.reserved_tag_format)))
    }

    /// Page `pgno`, which must be initialised.
    pub(crate) fn existing(&self, pgno: u32) -> Step<PageBuf> {
        self.read(pgno)?.ok_or_else(|| {
            format!("page {pgno} is not initialised: the database lacks data the logs need")
        })
    }

    /// The overlay can be sparse, but `recovered_file()` materialises the
    /// gap between the input and its last page. Bound both the number of
    /// changes and file growth, including on 32-bit readers.
    fn check_page_number(&self, pgno: u32) -> Step<()> {
        if pgno == 0 {
            return Err("page zero is not a database page".into());
        }
        let max_pages = (isize::MAX as usize / self.page_size).saturating_sub(2);
        if pgno as usize > max_pages
            || pgno.saturating_sub(self.file_pages) as usize
                > self.max_overlay_bytes / self.page_size
        {
            return Err(format!(
                "page {pgno} exceeds the recovered file growth limit"
            ));
        }
        Ok(())
    }

    /// Keep a changed page.
    pub(crate) fn store(&mut self, page: PageBuf) -> Step<()> {
        self.check_page_number(page.number)?;
        if !self.overlay.contains_key(&page.number)
            && self.overlay.len() >= self.max_overlay_bytes / self.page_size
        {
            return Err(format!(
                "more than {} bytes of pages changed (the limit set)",
                self.max_overlay_bytes
            ));
        }
        self.pages_extent = self.pages_extent.max(page.number);
        self.overlay.insert(page.number, page);
        Ok(())
    }

    /// Whether a change of a page at time `page_dbtime` to `dbtime` must be
    /// redone (`FLGNeedRedoCheckDbtimeBefore`).
    pub(crate) fn need_redo(
        &self,
        pgno: u32,
        page_dbtime: u64,
        dbtime: u64,
        before: u64,
    ) -> Step<bool> {
        if dbtime > page_dbtime {
            if page_dbtime != before {
                return Err(format!(
                    "page {pgno} is at database time {page_dbtime:#x}, the record at {} \
                     expects {before:#x} before its change to {dbtime:#x}: {}",
                    self.position,
                    if page_dbtime < before {
                        "changes are missing from the page (a lost flush or missing logs)"
                    } else {
                        "the page holds changes the logs don't explain"
                    }
                ));
            }
            Ok(true)
        } else if !self.future_logs {
            Err(format!(
                "page {pgno} is at database time {page_dbtime:#x}, newer than the record at {} \
                 ({dbtime:#x}), past the logs the database requires",
                self.position
            ))
        } else {
            Ok(false)
        }
    }

    /// `ErrLGRIAccessNewPage`: whether a page the record initialises must be
    /// initialised again.
    pub(crate) fn need_new_page(&self, pgno: u32, dbtime: u64) -> Step<bool> {
        self.check_page_number(pgno)?;
        if !self.future_logs || pgno > self.pages_extent {
            return Ok(true);
        }
        Ok(self.read(pgno)?.is_none_or(|page| dbtime > page.dbtime()))
    }

    /// A new, empty page (`ErrGetNewPreInitPageForRedo` and
    /// `ConsumePreInitPage`).
    pub(crate) fn new_page(&self, pgno: u32, objid: u32, dbtime: u64, flags: u32) -> PageBuf {
        PageBuf::new_page(
            pgno,
            self.page_size,
            objid,
            dbtime,
            flags,
            self.reserved_tag_format,
        )
    }

    // ---- sessions ----------------------------------------------------

    pub(crate) fn session(&mut self, procid: u16) -> &mut Session {
        self.sessions.entry(procid).or_default()
    }

    /// `ErrLGRICheckRedoConditionInTrx`: whether a record of a session on
    /// database `dbid` is replayed now (`Some(true)`), kept for its macro
    /// (`Some(false)`), or skipped (`None`).
    fn check_in_trx(
        &mut self,
        procid: u16,
        dbid: u8,
        dbtime: u64,
        record: &[u8],
        undo_info: bool,
    ) -> Option<bool> {
        let our = self.dbid == Some(dbid);
        let attached_after = self.position > self.header.attach_position;
        let session = self.session(procid);
        if !session.after_first_bt {
            return None;
        }
        if !undo_info && let Some(records) = session.macros.get_mut(&dbtime) {
            records.push(record.to_vec());
            return Some(false);
        }
        (our && attached_after).then_some(true)
    }

    // ---- the replay ---------------------------------------------------

    // One arm per record type, as ESE's `ErrLGRIRedoOperations` and
    // `ErrLGRIRedoOperation`.
    #[allow(clippy::too_many_lines)]
    fn record(&mut self, position: LogPosition, bytes: &[u8]) -> Step<()> {
        use RecordKind as K;
        self.position = position;
        let kind = RecordKind::decode(bytes).map_err(|problem| format!("{position}: {problem}"))?;
        match kind {
            K::Nop | K::RecoveryUndo { .. } | K::CreateDbFinish { .. } | K::SetDbVersion { .. } => {
            }
            // The engine started again, or stopped: every session ends.
            K::Init { .. } | K::Term { .. } => self.end_all_sessions()?,
            K::Begin {
                procid,
                level_from,
                levels,
                trx_begin0,
            } => {
                let session = self.session(procid);
                if session.after_first_bt || level_from == 0 {
                    if session.level == 0 {
                        if level_from != 0 {
                            return Err(format!(
                                "{position}: session {procid} begins from level {level_from} at \
                                 level 0"
                            ));
                        }
                        session.trx_begin0 = trx_begin0.unwrap_or_default();
                        session.began_at = Some(position);
                    }
                    let target = level_from.saturating_add(levels);
                    if target < session.level {
                        return Err(format!(
                            "{position}: session {procid} begins to level {target} from level {}",
                            session.level
                        ));
                    }
                    session.level = target;
                    session.after_first_bt = true;
                }
            }
            K::Commit {
                procid, level_to, ..
            } => {
                let session = self.session(procid);
                if session.after_first_bt {
                    if level_to >= session.level && session.level > 0 {
                        return Err(format!(
                            "{position}: session {procid} commits to level {level_to} at level {}",
                            session.level
                        ));
                    }
                    while session.level > level_to {
                        let level = session.level;
                        // VERCommitTransaction: changes move to the outer
                        // level, or are done with at level 0.
                        for rce in &mut session.rces {
                            if rce.level == level {
                                rce.level = level - 1;
                            }
                        }
                        session.level -= 1;
                    }
                    if session.level == 0 {
                        session.rces.clear();
                        session.deferred.clear();
                        session.began_at = None;
                        self.report.committed += 1;
                    }
                }
            }
            K::Rollback { procid, levels } => {
                let session = self.session(procid);
                if session.after_first_bt {
                    // The undo of each change was logged (lrtypUndo) and
                    // replayed already: drop what is left of the levels.
                    for _ in 0..levels {
                        if session.level == 0 {
                            break;
                        }
                        let level = session.level;
                        session.rces.retain(|rce| rce.level < level);
                        session.level -= 1;
                    }
                    if session.level == 0 {
                        session.rces.clear();
                        session.deferred.clear();
                        session.began_at = None;
                    }
                }
            }
            K::Macro {
                kind,
                procid,
                dbtime,
            } => match kind {
                RecordType::MacroBegin => {
                    let session = self.session(procid);
                    if session.macros.insert(dbtime, Vec::new()).is_some() {
                        return Err(format!(
                            "{position}: session {procid} begins a second macro at {dbtime:#x}"
                        ));
                    }
                }
                RecordType::MacroCommit => {
                    let session = self.session(procid);
                    let records = session.macros.remove(&dbtime);
                    if session.after_first_bt {
                        let records = records.unwrap_or_default();
                        self.macro_operation(procid, dbtime, &records)?;
                    }
                }
                _ => {
                    self.session(procid).macros.remove(&dbtime);
                }
            },
            K::CreateDb {
                dbid,
                database_signature,
                ..
            }
            | K::AttachDb {
                dbid,
                database_signature,
                ..
            } => {
                if database_signature == self.header.database_signature {
                    self.dbid = Some(dbid);
                    self.matched_database = true;
                } else if self.dbid == Some(dbid) {
                    self.dbid = None;
                }
            }
            K::DetachDb { dbid, .. } => {
                if self.dbid == Some(dbid) {
                    self.dbid = None;
                }
            }
            K::ExtendDb { dbid, pgno_last } => {
                if self.dbid == Some(dbid) && pgno_last > self.pages_extent {
                    self.pages_extent = pgno_last;
                }
            }
            K::Insert { node, .. }
            | K::FlagInsert { node, .. }
            | K::FlagInsertAndReplaceData { node, .. }
            | K::FlagDelete { node }
            | K::Delete { node }
            | K::Replace { node, .. }
            | K::UndoInfo { node, .. }
            | K::Undo { node, .. }
            | K::Delta { node, .. }
            | K::SetExternalHeader { node, .. }
            | K::EmptyTree { node, .. } => {
                let undo_info = matches!(kind, K::UndoInfo { .. });
                if self.check_in_trx(
                    node.page.procid,
                    node.page.dbid,
                    node.page.dbtime,
                    bytes,
                    undo_info,
                ) == Some(true)
                {
                    self.node_operation(&node, &kind)?;
                }
            }
            K::Split(ref split) => {
                self.in_macro(split.page.procid, split.page.dbid, split.page.dbtime, bytes)?;
            }
            K::Merge(ref merge) => {
                self.in_macro(merge.page.procid, merge.page.dbid, merge.page.dbtime, bytes)?;
            }
            K::CreateMultipleExtentFdp { page, .. } | K::CreateSingleExtentFdp { page, .. } => {
                if self.check_in_trx(page.procid, page.dbid, page.dbtime, bytes, false)
                    == Some(true)
                {
                    self.create_fdp(&kind)?;
                }
            }
            K::ConvertFdp { page, .. } => {
                if self.check_in_trx(page.procid, page.dbid, page.dbtime, bytes, false)
                    == Some(true)
                {
                    self.convert_fdp(&kind)?;
                }
            }
            K::NewPage {
                procid,
                dbid,
                pgno,
                objid,
                dbtime_after,
            } => {
                if self.check_in_trx(procid, dbid, dbtime_after, bytes, false) == Some(true)
                    && self.need_new_page(pgno, dbtime_after)?
                {
                    let mut page = PageBuf::new_page(
                        pgno,
                        self.page_size,
                        objid,
                        dbtime_after,
                        0,
                        self.reserved_tag_format,
                    );
                    // A pre-initialised page: no external header yet.
                    page.set_pre_init();
                    self.store(page)?;
                }
            }
            K::Other(kind) => self.other(kind, bytes)?,
        }
        Ok(())
    }

    /// A split or merge record: kept for its macro, which must be under way.
    fn in_macro(&mut self, procid: u16, dbid: u8, dbtime: u64, bytes: &[u8]) -> Step<()> {
        let position = self.position;
        let our = self.dbid == Some(dbid);
        let session = self.session(procid);
        if !session.after_first_bt {
            return Ok(());
        }
        match session.macros.get_mut(&dbtime) {
            Some(records) => {
                records.push(bytes.to_vec());
                Ok(())
            }
            None if !our => Ok(()),
            None => Err(format!(
                "{position}: a split or merge of session {procid} outside a macro"
            )),
        }
    }

    /// Record types replayed by doing nothing, and those refused.
    fn other(&mut self, kind: RecordType, bytes: &[u8]) -> Step<()> {
        use RecordType as T;
        match kind {
            // Diagnostics, backups, hints, and records that only matter to a
            // running instance, a revert snapshot or a passive copy.
            T::Trace
            | T::JetOp
            | T::ForceWriteLog
            | T::ForceLogRollover
            | T::ShutDownMark
            | T::FullBackup
            | T::IncBackup
            | T::Backup
            | T::Backup2
            | T::ExtRestore
            | T::ExtRestore2
            | T::MacroInfo
            | T::MacroInfo2
            | T::CommitCtx
            | T::ScanCheck
            | T::ScanCheck2
            | T::Nop2
            | T::ReAttach
            | T::SignalAttachDb
            | T::FreeFdp
            | T::PagePatchRequest
            | T::ExtentFreed
            | T::ExtentFreed2
            | T::Ignored9
            | T::Ignored10
            | T::Ignored11
            | T::Ignored12
            | T::Ignored13
            | T::Ignored14
            | T::Ignored15
            | T::Ignored16
            | T::Ignored17
            | T::Ignored18
            | T::Ignored19 => Ok(()),
            T::Refresh => {
                // Imitates a begin of transaction level 1.
                let procid = u16::from_le_bytes([bytes[1], bytes[2]]);
                let trx = u32::from_le_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]);
                let session = self.session(procid);
                if session.after_first_bt {
                    session.level = 1;
                    session.trx_begin0 = trx;
                }
                Ok(())
            }
            _ => Err(format!(
                "{}: log record type {} ({kind}) is not supported by this replay",
                self.position, kind as u8
            )),
        }
    }

    // ---- node operations (ErrLGRIRedoNodeOperation) -------------------

    // One arm per node operation, as ESE's `ErrLGRIRedoNodeOperation`.
    #[allow(clippy::too_many_lines)]
    fn node_operation(&mut self, node: &NodeFields, kind: &RecordKind<'_>) -> Step<()> {
        let p = &node.page;
        let position = self.position;
        let mut page = self.existing(p.pgno)?;
        let undo_info = matches!(kind, RecordKind::UndoInfo { .. });
        let redo = if undo_info {
            false
        } else {
            self.need_redo(p.pgno, page.dbtime(), p.dbtime, p.dbtime_before)?
        };
        if redo && page.objid() != node.objid_fdp {
            return Err(format!(
                "{position}: page {} belongs to object {}, the record to {}",
                p.pgno,
                page.objid(),
                node.objid_fdp
            ));
        }
        let iline = usize::from(p.iline);
        let version_flag = if versioned(p) { node::VERSION } else { 0 };
        let unique = p.unique();
        let fail = |problem: String| format!("{position} {}: {problem}", kind_name(kind));
        match kind {
            RecordKind::Insert {
                prefix_size,
                key,
                data,
                ..
            } => {
                let kdf = Kdf {
                    key: key.to_vec(),
                    data: data.to_vec(),
                    flags: if *prefix_size > 0 {
                        node::COMPRESSED
                    } else {
                        0
                    },
                    prefix_size: usize::from(*prefix_size),
                };
                if versioned(p) {
                    self.add_rce(
                        p.procid,
                        node,
                        Oper::Insert,
                        kdf.bookmark(unique),
                        Vec::new(),
                        0,
                        0,
                    )?;
                }
                if redo {
                    let mut inserted = kdf.clone();
                    inserted.flags |= version_flag;
                    node::insert(&mut page, iline, &inserted, inserted.prefix_size)
                        .map_err(fail)?;
                }
            }
            RecordKind::FlagInsert { key, data, .. } => {
                if versioned(p) {
                    let bm = Kdf {
                        key: key.to_vec(),
                        data: data.to_vec(),
                        ..Kdf::default()
                    }
                    .bookmark(unique);
                    self.add_rce(p.procid, node, Oper::Insert, bm, Vec::new(), 0, 0)?;
                }
                if redo {
                    let current = node::get(&page, iline).map_err(fail)?;
                    if !current.is_deleted() {
                        return Err(fail(format!(
                            "node {iline} of page {} is not deleted",
                            p.pgno
                        )));
                    }
                    node::reset_flag(&mut page, iline, node::DELETED).map_err(fail)?;
                    if version_flag != 0 {
                        node::set_flag(&mut page, iline, version_flag).map_err(fail)?;
                    }
                }
            }
            RecordKind::FlagInsertAndReplaceData {
                rceid_replace,
                key,
                data,
                ..
            } => {
                let bm = Kdf {
                    key: key.to_vec(),
                    data: data.to_vec(),
                    ..Kdf::default()
                }
                .bookmark(unique);
                if versioned(p) {
                    self.add_rce(p.procid, node, Oper::Insert, bm.clone(), Vec::new(), 0, 0)?;
                }
                if redo {
                    let current = node::get(&page, iline).map_err(fail)?;
                    if !current.is_deleted() {
                        return Err(fail(format!(
                            "node {iline} of page {} is not deleted",
                            p.pgno
                        )));
                    }
                    if versioned(p) {
                        let replace_bm = current.bookmark(unique);
                        let mut fields = *node;
                        fields.rceid = *rceid_replace;
                        self.add_rce(
                            p.procid,
                            &fields,
                            Oper::Replace,
                            replace_bm,
                            current.data.clone(),
                            0,
                            0,
                        )?;
                    }
                    let replaced = Kdf {
                        key: current.key.clone(),
                        data: data.to_vec(),
                        flags: (current.flags | version_flag) & !node::DELETED,
                        prefix_size: current.prefix_size,
                    };
                    node::replace_node(&mut page, iline, &replaced).map_err(fail)?;
                } else if versioned(p) {
                    self.session(p.procid).deferred.insert(*rceid_replace);
                }
            }
            RecordKind::Replace {
                diff,
                diff2,
                new_size,
                data,
                ..
            } => {
                if redo {
                    let current = node::get(&page, iline).map_err(fail)?;
                    let after = if *diff {
                        apply_diff(data, &current.data, *diff2).map_err(fail)?
                    } else {
                        data.to_vec()
                    };
                    if after.len() != usize::from(*new_size) {
                        return Err(fail(format!(
                            "the replaced data is {} bytes, the record says {new_size}",
                            after.len()
                        )));
                    }
                    if versioned(p) {
                        self.add_rce(
                            p.procid,
                            node,
                            Oper::Replace,
                            current.bookmark(true),
                            current.data.clone(),
                            0,
                            0,
                        )?;
                    }
                    node::replace_data(&mut page, iline, &after, version_flag).map_err(fail)?;
                } else if versioned(p) {
                    self.session(p.procid).deferred.insert(node.rceid);
                }
            }
            RecordKind::FlagDelete { .. } => {
                if redo {
                    let current = node::get(&page, iline).map_err(fail)?;
                    if versioned(p) {
                        self.add_rce(
                            p.procid,
                            node,
                            Oper::FlagDelete,
                            current.bookmark(unique),
                            Vec::new(),
                            0,
                            0,
                        )?;
                    }
                    node::set_flag(&mut page, iline, node::DELETED | version_flag).map_err(fail)?;
                } else if versioned(p) {
                    self.session(p.procid).deferred.insert(node.rceid);
                }
            }
            RecordKind::Delete { .. } => {
                if redo {
                    page.delete(iline).map_err(fail)?;
                }
            }
            RecordKind::Delta {
                bookmark_key,
                bookmark_data,
                delta,
                offset,
                wide,
                ..
            } => {
                if versioned(p) {
                    let bm = Bookmark {
                        key: bookmark_key.to_vec(),
                        data: bookmark_data.to_vec(),
                    };
                    let oper = if *wide { Oper::Delta64 } else { Oper::Delta };
                    self.add_rce(p.procid, node, oper, bm, Vec::new(), *delta, *offset)?;
                }
                if redo {
                    apply_delta(&mut page, iline, *offset, *delta, *wide).map_err(fail)?;
                    if version_flag != 0 {
                        node::set_flag(&mut page, iline, version_flag).map_err(fail)?;
                    }
                }
            }
            RecordKind::SetExternalHeader { data, .. } => {
                if redo {
                    page.set_external_header(&[data]).map_err(fail)?;
                }
            }
            RecordKind::UndoInfo {
                bookmark_key,
                bookmark_data,
                oper,
                data,
                ..
            } => {
                let session = self.session(p.procid);
                if session.level == 0 {
                    return Ok(());
                }
                session.deferred.remove(&node.rceid);
                if session.rces.iter().any(|rce| rce.rceid == node.rceid) {
                    return Ok(());
                }
                let Some(oper @ (Oper::Replace | Oper::FlagDelete)) = Oper::from_raw(*oper) else {
                    return Err(fail(format!("undo information for operation {oper}")));
                };
                let level = p.level.min(session.level);
                session.rces.push(Rce {
                    rceid: node.rceid,
                    level,
                    oper,
                    pgno_fdp: node.pgno_fdp,
                    unique,
                    bookmark: Bookmark {
                        key: bookmark_key.to_vec(),
                        data: bookmark_data.to_vec(),
                    },
                    before: data.to_vec(),
                    delta: 0,
                    offset: 0,
                });
                return Ok(());
            }
            RecordKind::Undo { oper, .. } => {
                let session = self.session(p.procid);
                if session.level == 0 {
                    return Err(fail("an undo outside a transaction".into()));
                }
                let found = session.rces.iter().position(|rce| rce.rceid == node.rceid);
                match found {
                    Some(index) => {
                        let rce = session.rces.remove(index);
                        if redo {
                            if Oper::from_raw(*oper) != Some(rce.oper) {
                                return Err(fail(format!(
                                    "undo of operation {oper}, the change was {:?}",
                                    rce.oper
                                )));
                            }
                            undo_on_page(&mut page, iline, &rce).map_err(fail)?;
                        }
                    }
                    None if redo => {
                        return Err(fail(format!(
                            "no change {} to undo on page {}: its before image was never logged",
                            node.rceid, p.pgno
                        )));
                    }
                    None => {}
                }
            }
            RecordKind::EmptyTree { pages, .. } => {
                self.free_empty_pages(node, pages)?;
                if redo {
                    // NDSetEmptyTree
                    if page.clines().map_err(fail)? != 1 {
                        return Err(fail(format!("root page {} has more than one line", p.pgno)));
                    }
                    page.delete(0).map_err(fail)?;
                    let flags = page.flags() & !PAGE_PARENT_OF_LEAF;
                    page.set_flags(flags | PAGE_LEAF);
                }
            }
            _ => return Err(fail("not a node operation".into())),
        }
        if redo {
            page.set_dbtime(p.dbtime);
            self.store(page)?;
            self.report.redone += 1;
        } else if !undo_info {
            self.report.already_applied += 1;
        }
        Ok(())
    }

    /// Add a version store entry for a change of session `procid`
    /// (`ErrVERModify`).
    #[allow(clippy::too_many_arguments)]
    fn add_rce(
        &mut self,
        procid: u16,
        node: &NodeFields,
        oper: Oper,
        bookmark: Bookmark,
        before: Vec<u8>,
        delta: i64,
        offset: u16,
    ) -> Step<()> {
        let position = self.position;
        let session = self.session(procid);
        if session.level == 0 {
            return Err(format!(
                "{position}: a versioned change of session {procid} outside a transaction"
            ));
        }
        session.rces.push(Rce {
            rceid: node.rceid,
            level: node.page.level.min(session.level),
            oper,
            pgno_fdp: node.pgno_fdp,
            unique: node.page.unique(),
            bookmark,
            before,
            delta,
            offset,
        });
        Ok(())
    }

    /// `ErrLGRIRedoFreeEmptyPages`: empty the pages an `EmptyTree` frees.
    fn free_empty_pages(&mut self, node: &NodeFields, list: &[u8]) -> Step<()> {
        // EMPTYPAGE: database time before, page number, flags.
        for entry in list.chunks(16) {
            let [b0, b1, b2, b3, b4, b5, b6, b7, p0, p1, p2, p3, ..] = *entry else {
                return Err(format!("{}: empty page list cut short", self.position));
            };
            let before = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
            let pgno = u32::from_le_bytes([p0, p1, p2, p3]);
            let mut page = self.existing(pgno)?;
            if self.need_redo(pgno, page.dbtime(), node.page.dbtime, before)? {
                let fail =
                    |problem: String| format!("{}: emptying page {pgno}: {problem}", self.position);
                if !page.is_root() {
                    node::set_page_prefix(&mut page, &[]).map_err(fail)?;
                }
                let clines = page.clines().map_err(fail)?;
                node::bulk_delete(&mut page, 0, clines).map_err(fail)?;
                let flags = page.flags() | PAGE_EMPTY;
                page.set_flags(flags);
                page.set_dbtime(node.page.dbtime);
                self.store(page)?;
            }
        }
        Ok(())
    }

    // ---- trees created (space) ------------------------------------------

    fn create_fdp(&mut self, kind: &RecordKind<'_>) -> Step<()> {
        match *kind {
            RecordKind::CreateMultipleExtentFdp {
                page,
                objid_fdp,
                pgno_oe,
                pgno_ae,
                pgno_fdp_parent,
                cpg_primary,
                page_flags,
            } => {
                let dbtime = page.dbtime;
                if self.need_new_page(page.pgno, dbtime)? {
                    let mut root = self.new_page(
                        page.pgno,
                        objid_fdp,
                        dbtime,
                        page_flags | PAGE_ROOT | PAGE_LEAF,
                    );
                    let header =
                        space_header(cpg_primary, pgno_fdp_parent, true, page.unique(), pgno_oe);
                    root.set_external_header(&[&header])
                        .map_err(|problem| format!("{}: {problem}", self.position))?;
                    self.store(root)?;
                }
                let last = page.pgno.saturating_add(cpg_primary).saturating_sub(1);
                for (pgno, avail) in [(pgno_oe, false), (pgno_ae, true)] {
                    if !self.need_new_page(pgno, dbtime)? {
                        continue;
                    }
                    let mut tree = self.new_page(
                        pgno,
                        objid_fdp,
                        dbtime,
                        page_flags | PAGE_ROOT | PAGE_LEAF | PAGE_SPACE_TREE,
                    );
                    let count = if avail {
                        cpg_primary.saturating_sub(3)
                    } else {
                        cpg_primary
                    };
                    create_extent_tree(&mut tree, last, count)
                        .map_err(|problem| format!("{}: {problem}", self.position))?;
                    self.store(tree)?;
                }
                self.report.redone += 1;
            }
            RecordKind::CreateSingleExtentFdp {
                page,
                objid_fdp,
                pgno_fdp_parent,
                cpg_primary,
                page_flags,
            } => {
                let needed = self.need_new_page(page.pgno, page.dbtime)?;
                if needed {
                    let mut root = self.new_page(
                        page.pgno,
                        objid_fdp,
                        page.dbtime,
                        page_flags | PAGE_ROOT | PAGE_LEAF,
                    );
                    let avail = if cpg_primary > 32 {
                        0xffff_ffff
                    } else {
                        let mut bits = 0u32;
                        for _ in 1..cpg_primary {
                            bits = (bits << 1) + 1;
                        }
                        bits
                    };
                    let header =
                        space_header(cpg_primary, pgno_fdp_parent, false, page.unique(), avail);
                    root.set_external_header(&[&header])
                        .map_err(|problem| format!("{}: {problem}", self.position))?;
                    self.store(root)?;
                    self.report.redone += 1;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// `ErrLGRIRedoConvertFDP`: a single-extent tree gets space trees.
    fn convert_fdp(&mut self, kind: &RecordKind<'_>) -> Step<()> {
        let RecordKind::ConvertFdp {
            page,
            objid_fdp,
            pgno_oe,
            pgno_ae,
            pgno_fdp_parent,
            pgno_secondary_first,
            cpg_primary,
            cpg_secondary,
            avail_bitmap,
            page_flags,
        } = *kind
        else {
            return Ok(());
        };
        let position = self.position;
        let fail = |problem: String| format!("{position} ConvertFdp: {problem}");
        let mut root = self.existing(page.pgno)?;
        let redo_root =
            self.need_redo(page.pgno, root.dbtime(), page.dbtime, page.dbtime_before)?;
        let redo_owned = self.need_new_page(pgno_oe, page.dbtime)?;
        let redo_avail = self.need_new_page(pgno_ae, page.dbtime)?;
        if !(redo_root || redo_owned || redo_avail) {
            self.report.already_applied += 1;
            return Ok(());
        }
        let extents = convert_extents(cpg_primary, page.pgno, avail_bitmap);
        if redo_owned {
            let mut oe = self.new_page(
                pgno_oe,
                objid_fdp,
                page.dbtime,
                page_flags | PAGE_ROOT | PAGE_LEAF | PAGE_SPACE_TREE,
            );
            oe.set_external_header(&[&[0u8; 16]]).map_err(fail)?;
            let secondary = extent_node(
                pgno_secondary_first
                    .saturating_add(cpg_secondary)
                    .saturating_sub(1),
                cpg_secondary,
            );
            node::insert(&mut oe, 0, &secondary, 0).map_err(fail)?;
            let primary = extent_node(
                page.pgno.saturating_add(cpg_primary).saturating_sub(1),
                cpg_primary,
            );
            let (at, _) = node::seek_geq(&oe, &primary.bookmark(true), true).map_err(fail)?;
            node::insert(&mut oe, at.unwrap_or(1), &primary, 0).map_err(fail)?;
            self.store(oe)?;
        }
        if redo_avail {
            let mut ae = self.new_page(
                pgno_ae,
                objid_fdp,
                page.dbtime,
                page_flags | PAGE_ROOT | PAGE_LEAF | PAGE_SPACE_TREE,
            );
            ae.set_external_header(&[&[0u8; 16]]).map_err(fail)?;
            let count = cpg_secondary.saturating_sub(2);
            if count != 0 {
                let secondary = extent_node(
                    pgno_secondary_first
                        .saturating_add(cpg_secondary)
                        .saturating_sub(1),
                    count,
                );
                node::insert(&mut ae, 0, &secondary, 0).map_err(fail)?;
            }
            for &(last, count) in extents.iter().rev() {
                let extent = extent_node(last, count);
                let at = if ae.clines().map_err(fail)? > 0 {
                    let (at, _) =
                        node::seek_geq(&ae, &extent.bookmark(true), true).map_err(fail)?;
                    at.unwrap_or(ae.clines().map_err(fail)?)
                } else {
                    0
                };
                node::insert(&mut ae, at, &extent, 0).map_err(fail)?;
            }
            self.store(ae)?;
        }
        if redo_root {
            let header = space_header(
                cpg_primary,
                pgno_fdp_parent,
                true,
                page.unique(),
                pgno_secondary_first,
            );
            set_space_header(&mut root, &header).map_err(fail)?;
            root.set_dbtime(page.dbtime);
            self.store(root)?;
        }
        self.report.redone += 1;
        Ok(())
    }

    // ---- macros -------------------------------------------------------

    fn macro_operation(&mut self, procid: u16, dbtime: u64, records: &[Vec<u8>]) -> Step<()> {
        let Some(first) = records.first() else {
            return Err(format!(
                "{}: macro of session {procid} at {dbtime:#x} committed with no operation",
                self.position
            ));
        };
        match RecordType::from_raw(first[0]) {
            Some(RecordType::Split2) => super::split::redo(self, procid, dbtime, records),
            Some(RecordType::Merge2) => super::merge::redo(self, procid, dbtime, records),
            Some(RecordType::Split | RecordType::Merge) => Err(format!(
                "{}: an old-format split or merge (ESE refuses it too)",
                self.position
            )),
            _ => Err(format!(
                "{}: macro of session {procid} starts with a record of type {}, not supported",
                self.position, first[0]
            )),
        }
    }

    /// Whether the macro records apply to this database now, as
    /// `ErrLGRICheckRedoCondition` decides for splits and merges.
    pub(crate) fn macro_applies(&self, dbid: u8) -> bool {
        self.dbid == Some(dbid) && self.position > self.header.attach_position
    }

    // ---- rollback -------------------------------------------------------

    /// `ErrLGRIEndAllSessions`: roll back every open transaction, then
    /// forget the sessions.
    fn end_all_sessions(&mut self) -> Step<()> {
        let sessions = std::mem::take(&mut self.sessions);
        for (procid, session) in sessions {
            if session.level == 0 {
                continue;
            }
            if !session.deferred.is_empty() {
                return Err(format!(
                    "{}: session {procid} left changes on written pages without logging their \
                     before images ({} of them): they can't be rolled back",
                    self.position,
                    session.deferred.len()
                ));
            }
            let operations = session.rces.len();
            for rce in session.rces.iter().rev() {
                self.undo(rce).map_err(|problem| {
                    format!(
                        "rolling back session {procid} (transaction {:#x}): {problem}",
                        session.trx_begin0
                    )
                })?;
            }
            self.report.rolled_back.push(RolledBack {
                procid,
                trx_begin0: session.trx_begin0,
                began_at: session.began_at,
                operations,
            });
        }
        Ok(())
    }

    /// Undo change `rce`, finding its node by bookmark (`ErrVERITryUndoLoggedOper`).
    fn undo(&mut self, rce: &Rce) -> Step<()> {
        let (pgno, iline) = self.seek(rce.pgno_fdp, &rce.bookmark, rce.unique)?;
        let mut page = self.existing(pgno)?;
        undo_on_page(&mut page, iline, rce)?;
        self.store(page)
    }

    /// Find the leaf node `bm` in the tree rooted at `root`.
    pub(crate) fn seek(&self, root: u32, bm: &Bookmark, unique: bool) -> Step<(u32, usize)> {
        let mut pgno = root;
        for _ in 0..16 {
            let page = self.existing(pgno)?;
            if page.is_leaf() {
                let (found, compare) = node::seek_geq(&page, bm, unique)?;
                return match found {
                    Some(iline) if compare == std::cmp::Ordering::Equal => Ok((pgno, iline)),
                    _ => Err(format!(
                        "the node to undo is not in tree {root} (page {pgno} searched)"
                    )),
                };
            }
            let iline = node::seek_internal_page(&page, bm)?;
            let kdf = node::get(&page, iline)?;
            pgno = node::child(&kdf, pgno)?;
        }
        Err(format!("tree {root} is deeper than 16 levels"))
    }
}

/// Undo `rce` on node `iline` of `page` (`ErrVERIUndo*Physical`).
fn undo_on_page(page: &mut PageBuf, iline: usize, rce: &Rce) -> Step<()> {
    match rce.oper {
        Oper::Insert => node::set_flag(page, iline, node::DELETED),
        Oper::FlagDelete => node::reset_flag(page, iline, node::DELETED),
        Oper::Replace => node::replace_data(page, iline, &rce.before, 0),
        Oper::Delta => apply_delta(page, iline, rce.offset, rce.delta.wrapping_neg(), false),
        Oper::Delta64 => apply_delta(page, iline, rce.offset, rce.delta.wrapping_neg(), true),
    }
}

/// Add `delta` to the 32 or 64-bit integer at `offset` of node `iline`'s
/// data (`ErrNDDelta`).
fn apply_delta(page: &mut PageBuf, iline: usize, offset: u16, delta: i64, wide: bool) -> Step<()> {
    let mut kdf = node::get(page, iline)?;
    let at = usize::from(offset);
    let size = if wide { 8 } else { 4 };
    let data_len = kdf.data.len();
    let field = kdf.data.get_mut(at..at + size).ok_or_else(|| {
        format!(
            "page {}: delta at {at} outside {data_len} bytes of data",
            page.number
        )
    })?;
    if wide {
        let value = i64::from_le_bytes(field.try_into().unwrap_or([0; 8]));
        field.copy_from_slice(&value.wrapping_add(delta).to_le_bytes());
    } else {
        let value = i32::from_le_bytes(field.try_into().unwrap_or([0; 4]));
        field.copy_from_slice(&value.wrapping_add(delta as i32).to_le_bytes());
    }
    node::replace_data(page, iline, &kdf.data, 0)
}

/// The after image of a replace logged as differences from the before
/// image (`ErrLGGetAfterImage`).
fn apply_diff(diff: &[u8], old: &[u8], diff2: bool) -> Step<Vec<u8>> {
    let mut new = Vec::with_capacity(old.len() + diff.len());
    let mut at = 0usize;
    let mut old_at = 0usize;
    let cut = || "replace difference cut short".to_owned();
    while at < diff.len() {
        let (ib, flags) = if diff2 {
            let ib = usize::from(u16::from_le_bytes([
                *diff.get(at).ok_or_else(cut)?,
                *diff.get(at + 1).ok_or_else(cut)?,
            ]));
            let flags = *diff.get(at + 2).ok_or_else(cut)?;
            at += 3;
            (ib, flags)
        } else {
            let raw = u16::from_le_bytes([
                *diff.get(at).ok_or_else(cut)?,
                *diff.get(at + 1).ok_or_else(cut)?,
            ]);
            at += 2;
            (usize::from(raw & 0x1fff), (raw >> 8) as u8 & 0xe0)
        };
        let same_length = flags & 0x20 != 0;
        let insert = flags & 0x40 != 0;
        let two_bytes = flags & 0x80 != 0;
        let read_len = |at: &mut usize| -> Step<usize> {
            if two_bytes {
                let len = usize::from(u16::from_le_bytes([
                    *diff.get(*at).ok_or_else(cut)?,
                    *diff.get(*at + 1).ok_or_else(cut)?,
                ]));
                *at += 2;
                Ok(len)
            } else {
                let len = usize::from(*diff.get(*at).ok_or_else(cut)?);
                *at += 1;
                Ok(len)
            }
        };
        if ib < old_at || ib > old.len() {
            return Err(format!("replace difference at {ib}, past {}", old.len()));
        }
        new.extend_from_slice(&old[old_at..ib]);
        old_at = ib;
        // The new length first, then (a replace of another length) the
        // old one.
        let new_len = read_len(&mut at)?;
        let old_len = if insert {
            0
        } else if same_length {
            new_len
        } else {
            read_len(&mut at)?
        };
        let bytes = diff.get(at..at + new_len).ok_or_else(cut)?;
        new.extend_from_slice(bytes);
        at += new_len;
        old_at += old_len;
        if old_at > old.len() {
            return Err(format!(
                "replace difference past the {} old bytes",
                old.len()
            ));
        }
    }
    new.extend_from_slice(&old[old_at..]);
    Ok(new)
}

/// A `SPACE_HEADER`: primary extent size, parent tree, flags, and the
/// single-extent availability bitmap or the owned-extent root.
fn space_header(
    cpg_primary: u32,
    parent: u32,
    multiple: bool,
    unique: bool,
    last: u32,
) -> [u8; 16] {
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(&cpg_primary.to_le_bytes());
    header[4..8].copy_from_slice(&parent.to_le_bytes());
    let mut flags = 0u8;
    if multiple {
        flags |= 0x01;
    }
    if !unique {
        flags |= 0x02;
    }
    header[8] = flags;
    header[12..16].copy_from_slice(&last.to_le_bytes());
    header
}

/// `NDSetExternalHeader(noderfSpaceHeader)`: replace the space header in a
/// root page's external header, whole or among its root fields.
fn set_space_header(root: &mut PageBuf, header: &[u8; 16]) -> Step<()> {
    let current = root.external_header()?.to_vec();
    if current.is_empty() || current.len() == header.len() {
        return root.set_external_header(&[header]);
    }
    // Root fields: a flags byte, then the fields present, space header
    // first.
    let flags = current[0];
    if flags & 0x01 == 0 {
        let mut fields = vec![flags | 0x01];
        fields.extend_from_slice(header);
        fields.extend_from_slice(&current[1..]);
        return root.set_external_header(&[&fields]);
    }
    let mut fields = current.clone();
    fields
        .get_mut(1..17)
        .ok_or("external header root fields cut short")?
        .copy_from_slice(header);
    root.set_external_header(&[&fields])
}

/// An extent node (`CSPExtentNodeKDF`, legacy format): the last page
/// big-endian as key, the page count as data.
fn extent_node(last: u32, count: u32) -> Kdf {
    Kdf {
        key: last.to_be_bytes().to_vec(),
        data: count.to_le_bytes().to_vec(),
        flags: 0,
        prefix_size: 0,
    }
}

/// `SPICreateExtentTree`: a space tree root with an empty split buffer and
/// one extent.
fn create_extent_tree(page: &mut PageBuf, last: u32, count: u32) -> Step<()> {
    page.set_external_header(&[&[0u8; 16]])?;
    if count != 0 {
        node::insert(page, 0, &extent_node(last, count), 0)?;
    }
    Ok(())
}

/// `SPIConvertCalcExtents`: the free extents of a single-extent tree, as
/// (last page, count), highest first.
fn convert_extents(cpg_primary: u32, pgno_fdp: u32, avail: u32) -> Vec<(u32, u32)> {
    const SMALL: u32 = 32;
    let mut extents: Vec<(u32, u32)> = Vec::new();
    let mut bit = 0x8000_0000u32;
    let mut pgno;
    if cpg_primary.saturating_sub(1) > SMALL {
        pgno = pgno_fdp.wrapping_add(cpg_primary).wrapping_sub(1);
        let count = cpg_primary - SMALL - 1;
        extents.push((pgno, count));
        pgno = pgno.wrapping_sub(count);
    } else {
        pgno = pgno_fdp.wrapping_add(SMALL);
        while bit != 0 && extents.is_empty() {
            if bit & avail != 0 {
                extents.push((pgno, 1));
            }
            pgno = pgno.wrapping_sub(1);
            bit >>= 1;
        }
    }
    while bit != 0 {
        if bit & avail != 0 {
            let last = extents.len().saturating_sub(1);
            let Some(&(prev_last, prev_count)) = extents.get(last) else {
                break;
            };
            let first = prev_last.wrapping_sub(prev_count).wrapping_add(1);
            if first.wrapping_sub(1) == pgno {
                extents[last].1 = prev_count.wrapping_add(1);
            } else {
                extents.push((pgno, 1));
            }
        }
        pgno = pgno.wrapping_sub(1);
        bit >>= 1;
    }
    extents
}

fn kind_name(kind: &RecordKind<'_>) -> &'static str {
    match kind {
        RecordKind::Insert { .. } => "Insert",
        RecordKind::FlagInsert { .. } => "FlagInsert",
        RecordKind::FlagInsertAndReplaceData { .. } => "FlagInsertAndReplaceData",
        RecordKind::FlagDelete { .. } => "FlagDelete",
        RecordKind::Delete { .. } => "Delete",
        RecordKind::Replace { .. } => "Replace",
        RecordKind::UndoInfo { .. } => "UndoInfo",
        RecordKind::Undo { .. } => "Undo",
        RecordKind::Delta { .. } => "Delta",
        RecordKind::SetExternalHeader { .. } => "SetExternalHeader",
        RecordKind::EmptyTree { .. } => "EmptyTree",
        _ => "record",
    }
}

impl PageBuf {
    /// Turn a new page into a pre-initialised one (`PreInitializeNewPage_`):
    /// no tags yet.
    pub(crate) fn set_pre_init(&mut self) {
        let size = self.page_size();
        let header = if self.is_small() { 40 } else { 80 };
        self.bytes[28..30].copy_from_slice(&((size - header) as u16).to_le_bytes());
        self.bytes[34..36].copy_from_slice(&0u16.to_le_bytes());
        let end = size;
        self.bytes[end - 4..end].fill(0);
        self.set_flags(PAGE_PRE_INIT | super::page::PAGE_NEW_RECORD_FORMAT);
    }
}

/// Where replay starts and the logs it reads, after checking they fit.
struct Plan<'s> {
    start: LogPosition,
    initial_dbid: Option<u8>,
    files: Vec<LogFile<'s>>,
    notes: Vec<String>,
}

fn plan<'s>(header: &Header, logs: &'s LogSet<'_>) -> Result<Plan<'s>, String> {
    let mut notes = Vec::new();
    let (files, mut left_out) = logs
        .stream(&header.log_signature)
        .map_err(|error| error.to_string())?;
    notes.append(&mut left_out);
    if files.is_empty() {
        return Err(format!(
            "no log file of the database's log stream ({}) was found",
            header.log_signature
        ));
    }
    let checkpoint: Option<Checkpoint> = match logs.checkpoint() {
        Some(Ok(checkpoint)) if checkpoint.signature == header.log_signature => Some(checkpoint),
        Some(Ok(checkpoint)) => {
            notes.push(format!(
                "the checkpoint file belongs to another log stream ({}): left out",
                checkpoint.signature
            ));
            None
        }
        Some(Err(error)) => {
            notes.push(format!(
                "the checkpoint file can't be used ({error}): left out"
            ));
            None
        }
        None => None,
    };
    let (min_required, max_required) = header.log_generations_required;
    let lowest = files[0].generation();
    let highest = files[files.len() - 1].generation();
    let first_data = |generation: u32| LogPosition {
        generation,
        sector: 0,
        offset: 0,
    };
    let mut start = if let Some(checkpoint) = &checkpoint {
        checkpoint.checkpoint
    } else {
        notes.push("no usable checkpoint file: replay starts at the oldest log required".into());
        first_data(if min_required > 0 {
            min_required
        } else {
            lowest
        })
    };
    if min_required > 0 && min_required < start.generation {
        notes.push(format!(
            "the database requires log generation {min_required:#X}, older than the checkpoint's \
             {:#X}: replay starts there",
            start.generation
        ));
        start = first_data(min_required);
    }
    if start.generation < lowest {
        return Err(format!(
            "log generation {:#X} (where replay must start) is missing; the oldest found is {lowest:#X}",
            start.generation
        ));
    }
    if max_required > highest {
        return Err(format!(
            "the database requires log generations up to {max_required:#X}, the newest found is \
             {highest:#X}"
        ));
    }
    if header.log_generation_committed > highest {
        return Err(format!(
            "the database has committed changes up to log generation {:#X}, the newest found is \
             {highest:#X}: replaying would lose them",
            header.log_generation_committed
        ));
    }
    let files: Vec<LogFile<'s>> = files
        .into_iter()
        .filter(|file| file.generation() >= start.generation)
        .collect();
    let initial_dbid = validate_range(header, &files, start, checkpoint.as_ref())?;
    Ok(Plan {
        start,
        initial_dbid,
        files,
        notes,
    })
}

/// Check the required generations before applying any changes. A missing
/// initial database ID is allowed if the database is attached during redo.
fn validate_range(
    header: &Header,
    files: &[LogFile<'_>],
    start: LogPosition,
    checkpoint: Option<&Checkpoint>,
) -> Step<Option<u8>> {
    for pair in files.windows(2) {
        crate::log::set::check_sequence(&pair[0], &pair[1]).map_err(|error| error.to_string())?;
    }
    let Some(first) = files
        .first()
        .filter(|file| file.generation() == start.generation)
    else {
        return Err(format!("log generation {:#X} is missing", start.generation));
    };
    for file in files {
        if file.header.page_size != header.page_size {
            return Err(format!(
                "log generation {:#X} has page size {}, the database uses {}",
                file.generation(),
                file.header.page_size,
                header.page_size
            ));
        }
    }
    if start > first.end()
        || (start.sector < first.header.header_sectors && (start.sector != 0 || start.offset != 0))
        || usize::from(start.offset) >= crate::log::SEGMENT_SIZE
    {
        return Err(format!(
            "checkpoint {start} is outside the log data ending at {}",
            first.end()
        ));
    }
    if let Some(last) = files.last()
        && header.attach_position >= last.end()
    {
        return Err(format!(
            "log stream ends at {} before the database attachment at {}",
            last.end(),
            header.attach_position
        ));
    }
    // A checkpoint later than the required generation can describe a
    // different set of attached databases. Use the first log in that case.
    let attachments = checkpoint
        .filter(|cp| cp.checkpoint == start && !cp.attachments.is_empty())
        .map_or(&first.header.attachments, |cp| &cp.attachments);
    Ok(attachments
        .iter()
        .find(|attachment| attachment.database_signature == header.database_signature)
        .map(|attachment| attachment.dbid))
}

/// Replay `logs` onto the pages of database `file` (its header parsed):
/// the report and, when applied, the pages changed.
pub(crate) fn replay(
    file: &[u8],
    header: &Header,
    logs: &LogSet<'_>,
    options: &ReplayOptions,
) -> (ReplayReport, Option<Overlay>) {
    let refused = |reason: String| (ReplayReport::new(ReplayOutcome::Refused(reason)), None);
    match header.state {
        DatabaseState::CleanShutdown => {
            return (
                ReplayReport::new(ReplayOutcome::NotNeeded(
                    "the database was shut down cleanly".into(),
                )),
                None,
            );
        }
        DatabaseState::DirtyShutdown => {}
        other => return refused(format!("database state {other:?} is not replayed")),
    }
    if header.from_shadow {
        return refused("the database header was read from its shadow copy".into());
    }
    let page_size = header.page_size as usize;
    if file.len() < 2 * page_size || !file.len().is_multiple_of(page_size) {
        return refused("the database has incomplete header pages or a partial last page".into());
    }
    if crate::bytes::u32_at(file, 0) != Some(crate::checksum::header(&file[..page_size])) {
        return refused("the database header checksum is invalid".into());
    }
    if !header.database_signature.is_set() {
        return refused("the database header has no database signature".into());
    }
    if !header.log_signature.is_set() {
        return refused("the database header has no log signature".into());
    }
    let plan = match plan(header, logs) {
        Ok(plan) => plan,
        Err(reason) => return refused(reason),
    };
    let mut engine = Engine::new(file, header, options);
    engine.report.notes = plan.notes;
    engine.report.start = Some(plan.start);
    engine.dbid = plan.initial_dbid;
    engine.matched_database = plan.initial_dbid.is_some();
    match run(&mut engine, &plan.files, plan.start, options) {
        Ok(()) => {}
        Err(reason) => {
            let mut report = engine.report;
            report.outcome = ReplayOutcome::Refused(reason);
            return (report, None);
        }
    }
    let mut overlay = Overlay::new();
    for (pgno, mut page) in std::mem::take(&mut engine.overlay) {
        let flags = page.flags();
        if flags & PAGE_PRE_INIT == 0 {
            page.set_flags(flags | PAGE_NEW_CHECKSUM_FORMAT);
        }
        page.seal();
        overlay.insert(pgno, page.bytes);
    }
    engine.report.pages_changed = overlay.len();
    (engine.report, Some(overlay))
}

fn run(
    engine: &mut Engine<'_>,
    files: &[LogFile<'_>],
    start: LogPosition,
    options: &ReplayOptions,
) -> Step<()> {
    let max_required = engine.header.log_generations_required.1;
    let mut first_time: Option<Timestamp> = None;
    let mut last_time: Option<Timestamp> = None;
    let mut end = start;
    for file in files {
        let generation = file.generation();
        engine.future_logs = max_required == 0 || generation <= max_required;
        for record in file.records() {
            let (position, bytes) = record.map_err(|error| error.to_string())?;
            if position < start {
                continue;
            }
            // A checkpoint at a sector boundary can precede padding.
            // An intra-sector checkpoint must be a real record boundary.
            if engine.report.records == 0 && start.offset != 0 && position != start {
                return Err(format!("checkpoint {start} is not a record boundary"));
            }
            engine.report.records += 1;
            if engine.report.records > options.max_records {
                return Err(format!(
                    "more than {} log records (the limit set)",
                    options.max_records
                ));
            }
            if first_time.is_none() {
                first_time = file.segment_time(position.sector.max(file.header.header_sectors));
            }
            engine.record(position, &bytes)?;
        }
        end = file.end();
        let last_sector = end.sector.saturating_sub(1);
        if let Some(time) = file.segment_time(last_sector) {
            last_time = Some(time);
        }
    }
    if engine.report.records == 0 {
        return Err(format!("no records at or after the replay start {start}"));
    }
    if !engine.matched_database {
        return Err("no attachment in these logs matches the database signature".into());
    }
    engine.position = end;
    engine.end_all_sessions()?;
    engine.report.end = Some(end);
    engine.report.generations = Some((
        files.first().map_or(0, LogFile::generation),
        files.last().map_or(0, LogFile::generation),
    ));
    engine.report.first_time = first_time;
    engine.report.last_time = last_time;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differences_rebuild_the_after_image() {
        // DIFFHDR2: replace 2 bytes at 1 with the same length.
        let old = b"abcdef";
        let diff = [1, 0, 0x20, 2, b'X', b'Y'];
        assert_eq!(apply_diff(&diff, old, true).unwrap(), b"aXYdef");
        // Insert 1 byte at 3, then replace 2 bytes at 4 with none.
        let diff = [3, 0, 0x40, 1, b'+', 4, 0, 0x00, 0, 2];
        assert_eq!(apply_diff(&diff, old, true).unwrap(), b"abc+d");
        // Old DIFFHDR: offset and flags in one word.
        let word: u16 = 1 | 0x2000;
        let mut diff = word.to_le_bytes().to_vec();
        diff.extend([1, b'Z']);
        assert_eq!(apply_diff(&diff, old, false).unwrap(), b"aZcdef");
        assert!(apply_diff(&[9, 0, 0x20, 5, 1], old, true).is_err());
    }

    #[test]
    fn single_extent_space_converts_to_extents() {
        // Pages 2..=4 free of a 5-page tree at page 1 (bits for pages FDP+1..).
        let extents = convert_extents(5, 1, 0b1110 << 28);
        assert_eq!(extents.len(), 1);
        let total: u32 = extents.iter().map(|(_, count)| count).sum();
        assert_eq!(total, 3);
    }

    #[test]
    fn a_new_page_cannot_alias_page_one_or_expand_the_copy_without_limit() {
        let mut file = crate::header::tests::header_page(4096, 2);
        file.resize(3 * 4096, 0);
        let header = Header::parse(&file, &mut Vec::new()).unwrap();
        let options = ReplayOptions {
            max_overlay_bytes: 4096,
            ..ReplayOptions::default()
        };
        let mut engine = Engine::new(&file, &header, &options);
        // One page may be added after the existing page 1. Writing a
        // single far-away page must not allow an arbitrarily large gap.
        for number in [0, 3, u32::MAX] {
            let page = engine.new_page(number, 1, 5, PAGE_LEAF);
            assert!(engine.store(page).is_err(), "stored page {number}");
            assert!(engine.overlay.is_empty());
        }
        engine.store(engine.new_page(2, 1, 5, PAGE_LEAF)).unwrap();
        engine.store(engine.new_page(2, 1, 6, PAGE_LEAF)).unwrap();
        assert!(engine.store(engine.new_page(1, 1, 5, PAGE_LEAF)).is_err());
    }

    #[test]
    fn undo_of_the_minimum_escrow_delta_wraps_like_redo() {
        let mut page = PageBuf::new_page(1, 4096, 1, 2, PAGE_LEAF, false);
        let original = 17_i64.to_le_bytes();
        let node = Kdf {
            key: b"key".to_vec(),
            data: original.to_vec(),
            ..Kdf::default()
        };
        node::insert(&mut page, 0, &node, 0).unwrap();
        let rce = Rce {
            oper: Oper::Delta64,
            delta: i64::MIN,
            offset: 0,
            rceid: 1,
            level: 1,
            pgno_fdp: 1,
            bookmark: node.bookmark(true),
            unique: true,
            before: Vec::new(),
        };
        apply_delta(&mut page, 0, 0, rce.delta, true).unwrap();
        undo_on_page(&mut page, 0, &rce).unwrap();
        assert_eq!(node::get(&page, 0).unwrap().data, original);
    }
}
