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

//! Log records (`logapi.hxx`): a type byte, then a packed structure of a
//! size fixed per type, then, for most types, variable data whose size the
//! fixed part gives (`CbLGSizeOfRec`). The type list, the fixed sizes and
//! the field layouts are Microsoft's.
//!
//! [`size`] is how records are delimited; [`RecordKind::decode`] reads the
//! fields of the types the replay needs, and only names the others.

use std::borrow::Cow;

use super::{LogPosition, SIGNATURE_SIZE, Signature, Timestamp};
use crate::bytes::{slice_at, u8_at, u16_at, u32_at, u64_at};

pub(crate) const LRTYP_NOP: u8 = 0;
pub(crate) const LRTYP_FRAGMENT_BEGIN: u8 = 76;
pub(crate) const LRTYP_FRAGMENT: u8 = 77;

macro_rules! record_types {
    ($($name:ident = $value:literal, $fixed:expr;)*) => {
        /// A log record type (`LRTYP`).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(u8)]
        #[allow(missing_docs)]
        pub enum RecordType {
            $($name = $value,)*
        }

        impl RecordType {
            /// The type of raw value `raw`, if ESE defines one.
            #[must_use]
            pub fn from_raw(raw: u8) -> Option<Self> {
                match raw {
                    $($value => Some(Self::$name),)*
                    _ => None,
                }
            }

            /// The size of the type's fixed part (`mplrtypn`), zero for
            /// types no longer written.
            #[must_use]
            pub fn fixed_size(self) -> usize {
                match self {
                    $(Self::$name => $fixed,)*
                }
            }

            /// Its name, as ESE's log dump prints it, without the prefix.
            #[must_use]
            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$name => stringify!($name),)*
                }
            }
        }
    };
}

/// Fixed sizes of the packed record structures.
const LR: usize = 1;
const LRPAGE: usize = 32;
const LRNODE: usize = 44;
const LRIGNORED: usize = 5;
const LRTRX: usize = 3;
const DBMS_PARAM: usize = 567;
const LRSPLIT: usize = 102;
const LRMERGE: usize = 88;

record_types! {
    Nop = 0, LR;
    Init = 1, LR + DBMS_PARAM;
    Term = 2, 18;
    MultiSectorFlush = 3, 9;
    End = 4, LR;
    Begin = 5, LRTRX + 1;
    Commit = 6, LRTRX + 1;
    Rollback = 7, LRTRX + 1;
    Begin0 = 8, LRTRX + 1 + 4;
    Commit0 = 9, LRTRX + 1 + 4;
    Refresh = 10, LRTRX + 4;
    MacroBegin = 11, LRTRX + 8;
    MacroCommit = 12, LRTRX + 8;
    MacroAbort = 13, LRTRX + 8;
    CreateDb = 14, 43;
    AttachDb = 15, 75;
    DetachDb = 16, 7;
    RecoveryUndo = 17, LR;
    RecoveryQuit = 18, 18;
    FullBackup = 19, 3;
    IncBackup = 20, 3;
    JetOp = 21, 4;
    Trace = 22, 5;
    ShutDownMark = 23, LR;
    CreateMultipleExtentFdp = 24, LRPAGE + 24;
    CreateSingleExtentFdp = 25, LRPAGE + 16;
    ConvertFdpObsolete = 26, LRPAGE + 28;
    Split = 27, LRSPLIT;
    Merge = 28, LRMERGE;
    Insert = 29, LRNODE + 6;
    FlagInsert = 30, LRNODE + 4;
    FlagInsertAndReplaceData = 31, LRNODE + 8;
    FlagDelete = 32, LRNODE;
    Replace = 33, LRNODE + 6;
    ReplaceD = 34, LRNODE + 6;
    Delete = 35, LRNODE;
    UndoInfo = 36, LRNODE + 12;
    Delta = 37, LRNODE + 10;
    SetExternalHeader = 38, LRNODE + 2;
    Undo = 39, LRNODE + 7;
    SlvPageAppendObsolete = 40, 0;
    SlvSpaceObsolete = 41, 0;
    Checksum = 42, 22;
    SlvPageMoveObsolete = 43, 0;
    ForceDetachDbObsolete = 44, 0;
    ExtRestore = 45, 3;
    Backup = 46, 5;
    UpgradeDbObsolete = 47, 0;
    EmptyTree = 48, LRNODE + 2;
    Init2 = 49, LR + DBMS_PARAM + 8;
    Term2 = 50, 26;
    RecoveryUndo2 = 51, 9;
    RecoveryQuit2 = 52, 26;
    BeginDt = 53, LRTRX + 1 + 4;
    PrepCommit = 54, LRTRX + 4;
    PrepRollback = 55, LRTRX;
    DbListObsolete = 56, 0;
    ForceWriteLog = 57, LRTRX;
    ConvertFdp2 = 58, LRPAGE + 36;
    ExtRestore2 = 59, 3;
    Backup2 = 60, 35;
    ForceLogRollover = 61, 5;
    Split2 = 62, LRSPLIT + 8;
    Merge2 = 63, LRMERGE + 8;
    Scrub = 64, LRNODE + 10;
    PageMove = 65, LRPAGE + 64;
    PagePatchRequest = 66, 46;
    MacroInfo = 67, LRIGNORED;
    ExtendDb = 68, LRIGNORED;
    CommitCtx = 69, LRIGNORED;
    ScanCheck = 70, LRIGNORED;
    Nop2 = 71, LRIGNORED;
    ReAttach = 72, LRIGNORED;
    MacroInfo2 = 73, LRIGNORED;
    FreeFdp = 74, LRIGNORED;
    Ignored9 = 75, LRIGNORED;
    FragmentBegin = 76, 7;
    Fragment = 77, 3;
    ShrinkDb = 78, 10;
    CreateDbFinish = 79, 4;
    RecoveryQuitKeepAttachments = 80, 26;
    TrimDb = 81, 10;
    Ignored10 = 82, LRIGNORED;
    Ignored11 = 83, LRIGNORED;
    Ignored12 = 84, LRIGNORED;
    Ignored13 = 85, LRIGNORED;
    Ignored14 = 86, LRIGNORED;
    Ignored15 = 87, LRIGNORED;
    Ignored16 = 88, LRIGNORED;
    Ignored17 = 89, LRIGNORED;
    Ignored18 = 90, LRIGNORED;
    Ignored19 = 91, LRIGNORED;
    SetDbVersion = 92, 14;
    Delta64 = 93, LRNODE + 14;
    ShrinkDb2 = 94, 10;
    NewPage = 95, 20;
    RootPageMove = 96, 16;
    SignalAttachDb = 97, 2;
    ScanCheck2 = 98, 27;
    ShrinkDb3 = 99, 18;
    ExtentFreed = 100, 11;
    ExtentFreed2 = 101, 19;
}

impl std::fmt::Display for RecordType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// The size of the record starting `bytes` (`CbLGSizeOfRec`), or why it
/// can't be known: a type ESE doesn't define or no longer writes, or a
/// fixed part cut short.
pub(crate) fn size(bytes: &[u8]) -> Result<usize, String> {
    use RecordType as T;
    let raw = *bytes.first().ok_or("an empty record")?;
    let kind = RecordType::from_raw(raw).ok_or_else(|| format!("unknown record type {raw}"))?;
    let fixed = kind.fixed_size();
    if fixed == 0 {
        return Err(format!("record type {raw} ({kind}) is no longer written"));
    }
    if bytes.len() < fixed {
        return Err(format!(
            "{kind} record cut short: {} of {fixed} fixed bytes",
            bytes.len()
        ));
    }
    // A variable part can combine multiple u32 fields. Widen before
    // adding, then check the entire record size on the host architecture.
    let f = |at| u64::from(u16_at(bytes, at).unwrap_or_default());
    let long = |at| u64::from(u32_at(bytes, at).unwrap_or_default());
    let variable = match kind {
        T::FullBackup | T::IncBackup | T::ExtRestore | T::ExtRestore2 | T::Fragment => f(1),
        T::Backup | T::Trace | T::ForceLogRollover => f(3),
        T::Backup2 => f(33),
        T::CreateDb => {
            let version_info = u8_at(bytes, 42).unwrap_or_default() & 0x04 != 0;
            f(40) + if version_info { 4 } else { 0 }
        }
        T::AttachDb => f(72),
        T::DetachDb => f(4),
        T::Split => f(LRSPLIT - 6) + f(LRSPLIT - 4) + f(LRSPLIT - 2),
        T::Split2 => f(LRSPLIT - 6) + f(LRSPLIT - 4) + f(LRSPLIT - 2) + long(LRSPLIT + 4),
        T::Merge => f(LRMERGE - 2),
        T::Merge2 => f(LRMERGE - 2) + long(LRMERGE + 4),
        T::PageMove => long(LRPAGE + 56) + long(LRPAGE + 60),
        T::EmptyTree | T::SetExternalHeader => f(LRNODE),
        T::Delta | T::Delta64 | T::FlagInsert | T::FlagInsertAndReplaceData | T::Undo => {
            f(LRNODE) + f(LRNODE + 2)
        }
        T::Insert => f(LRNODE) + f(LRNODE + 2) + f(LRNODE + 4),
        T::Replace | T::ReplaceD => f(LRNODE) & 0x7fff,
        T::UndoInfo => f(LRNODE) + f(LRNODE + 2) + f(LRNODE + 10),
        T::Scrub => f(LRNODE + 8),
        T::PrepCommit => long(3),
        T::MacroInfo
        | T::ExtendDb
        | T::CommitCtx
        | T::ScanCheck
        | T::Nop2
        | T::ReAttach
        | T::MacroInfo2
        | T::FreeFdp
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
        | T::Ignored19 => long(1),
        T::FragmentBegin => f(5),
        _ => 0,
    };
    usize::try_from(fixed as u64 + variable).map_err(|_| format!("{kind} record size overflows"))
}

/// The fields every page operation record starts with (`LRPAGE_`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageFields {
    /// The session (`PROCID`).
    pub procid: u16,
    /// The database's number in the log stream.
    pub dbid: u8,
    /// The page changed.
    pub pgno: u32,
    /// The page's database time after the change.
    pub dbtime: u64,
    /// The page's database time before the change.
    pub dbtime_before: u64,
    /// When the session's transaction began (`TRX`).
    pub trx_begin0: u32,
    /// The session's transaction level.
    pub level: u8,
    /// The line (node) changed.
    pub iline: u16,
    /// `fLRPage*` flags: versioned 0x01, unique 0x04, space 0x08, concurrent
    /// create index 0x10, system task 0x20.
    pub flags: u8,
}

/// `fLRPageVersioned`, `fLRPageUnique`, `fLRPageSpace`.
pub(crate) const PAGE_VERSIONED: u8 = 0x01;
pub(crate) const PAGE_UNIQUE: u8 = 0x04;
pub(crate) const PAGE_SPACE: u8 = 0x08;

impl PageFields {
    fn at(bytes: &[u8]) -> Self {
        Self {
            procid: u16_at(bytes, 1).unwrap_or_default(),
            dbid: u8_at(bytes, 3).unwrap_or_default(),
            pgno: u32_at(bytes, 4).unwrap_or_default(),
            dbtime: u64_at(bytes, 8).unwrap_or_default(),
            dbtime_before: u64_at(bytes, 16).unwrap_or_default(),
            trx_begin0: u32_at(bytes, 24).unwrap_or_default(),
            level: u8_at(bytes, 28).unwrap_or_default(),
            iline: u16_at(bytes, 29).unwrap_or_default(),
            flags: u8_at(bytes, 31).unwrap_or_default(),
        }
    }

    /// Whether the change was versioned (in a transaction, undoable).
    #[must_use]
    pub fn versioned(&self) -> bool {
        self.flags & PAGE_VERSIONED != 0
    }

    /// Whether the tree has unique keys.
    #[must_use]
    pub fn unique(&self) -> bool {
        self.flags & PAGE_UNIQUE != 0
    }

    /// Whether it changed a space tree.
    #[must_use]
    pub fn space(&self) -> bool {
        self.flags & PAGE_SPACE != 0
    }
}

/// The fields every node operation record starts with (`LRNODE_`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeFields {
    /// The page fields.
    pub page: PageFields,
    /// The version store entry it created (`RCEID`).
    pub rceid: u32,
    /// The root page of the tree (`pgnoFDP`).
    pub pgno_fdp: u32,
    /// The tree's object identifier.
    pub objid_fdp: u32,
}

impl NodeFields {
    fn at(bytes: &[u8]) -> Self {
        Self {
            page: PageFields::at(bytes),
            rceid: u32_at(bytes, 32).unwrap_or_default(),
            pgno_fdp: u32_at(bytes, 36).unwrap_or_default(),
            objid_fdp: u32_at(bytes, 40).unwrap_or_default(),
        }
    }
}

/// A split (`LRSPLIT_`, `lrtypSplit2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitFields<'b> {
    /// The page split, its times, the session, the level.
    pub page: PageFields,
    /// The new page.
    pub pgno_new: u32,
    /// The right sibling (leaf splits).
    pub pgno_right: u32,
    /// The right sibling's time before.
    pub dbtime_right_before: u64,
    /// The parent page.
    pub pgno_parent: u32,
    /// The parent's time before.
    pub dbtime_parent_before: u64,
    /// The tree's root page.
    pub pgno_fdp: u32,
    /// The tree's object identifier.
    pub objid_fdp: u32,
    /// `SPLITTYPE`: vertical 0, right 1, append 2.
    pub split_type: u8,
    /// `SPLITOPER`: none 0, insert 1, replace 2, flag insert and replace
    /// data 3.
    pub split_oper: u8,
    /// The line of the operation.
    pub iline_oper: u16,
    /// The first line moved to the new page.
    pub iline_split: u16,
    /// Lines of the split page, the operation's counted.
    pub clines: u16,
    /// The new page's flags.
    pub new_page_flags: u32,
    /// The split page's flags afterwards.
    pub split_page_flags: u32,
    /// Uncommitted free bytes of the source and destination pages.
    pub unc_free_src: i16,
    /// See `unc_free_src`.
    pub unc_free_dest: i16,
    /// The line whose key is the split page's new prefix, or -1.
    pub iline_prefix_split: i32,
    /// The line whose key is the new page's prefix, or -1.
    pub iline_prefix_new: i32,
    /// The key to insert in the parent.
    pub key_parent: &'b [u8],
    /// The split page's prefix before.
    pub prefix_split_old: &'b [u8],
    /// The split page's prefix after.
    pub prefix_split_new: &'b [u8],
    /// The split page's image before (`lrtypSplit2`, possibly compressed),
    /// and its flags: dehydrated 0x1, Xpress 0x2.
    pub before_image: &'b [u8],
    /// See `before_image`.
    pub before_image_flags: u32,
}

/// A merge (`LRMERGE_`, `lrtypMerge2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeFields<'b> {
    /// The page merged away, its times, the session.
    pub page: PageFields,
    /// The right sibling.
    pub pgno_right: u32,
    /// Its time before.
    pub dbtime_right_before: u64,
    /// The left sibling.
    pub pgno_left: u32,
    /// Its time before.
    pub dbtime_left_before: u64,
    /// The parent.
    pub pgno_parent: u32,
    /// Its time before.
    pub dbtime_parent_before: u64,
    /// The tree's root page.
    pub pgno_fdp: u32,
    /// The tree's object identifier.
    pub objid_fdp: u32,
    /// Bytes of the lines moved, and the most they may take.
    pub size_total: u16,
    /// See `size_total`.
    pub size_max_total: u16,
    /// Uncommitted free bytes of the destination page.
    pub unc_free_dest: u16,
    /// The line in the parent.
    pub iline_merge: u16,
    /// `fLRMerge*`: key change 0x1, delete node 0x2, empty page 0x4.
    pub flags: u8,
    /// `MERGETYPE`.
    pub merge_type: u8,
    /// The separator key for the grandparent.
    pub key_parent_sep: &'b [u8],
    /// The page's image before (`lrtypMerge2`) and its flags.
    pub before_image: &'b [u8],
    /// See `before_image`.
    pub before_image_flags: u32,
}

/// A decoded record: the fields of the types the replay reads, the type
/// alone for the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum RecordKind<'b> {
    /// Padding.
    Nop,
    /// The instance started (`Init`, `Init2`).
    Init { time: Option<Timestamp> },
    /// The instance stopped, or a recovery ended (`Term`, `Term2`,
    /// `RecoveryQuit*`).
    Term {
        kind: RecordType,
        undo: LogPosition,
        redo_from: LogPosition,
        time: Option<Timestamp>,
    },
    /// A recovery's undo phase began.
    RecoveryUndo { time: Option<Timestamp> },
    /// Transaction levels begun: from `level_from`, `levels` of them.
    Begin {
        procid: u16,
        level_from: u8,
        levels: u8,
        trx_begin0: Option<u32>,
    },
    /// Transaction levels committed down to `level_to`.
    Commit {
        procid: u16,
        level_to: u8,
        trx_commit0: Option<u32>,
    },
    /// Transaction levels rolled back.
    Rollback { procid: u16, levels: u8 },
    /// A multi-page operation (split, merge) began, committed or aborted.
    Macro {
        kind: RecordType,
        procid: u16,
        dbtime: u64,
    },
    /// A database created.
    CreateDb {
        procid: u16,
        dbid: u8,
        database_signature: Signature,
        path: String,
    },
    /// A database creation completed.
    CreateDbFinish { procid: u16, dbid: u8 },
    /// A database attached.
    AttachDb {
        procid: u16,
        dbid: u8,
        consistent: LogPosition,
        database_signature: Signature,
        log_signature: Signature,
        path: String,
    },
    /// A database detached.
    DetachDb { procid: u16, dbid: u8, path: String },
    /// A tree created with its own space trees.
    CreateMultipleExtentFdp {
        page: PageFields,
        objid_fdp: u32,
        pgno_oe: u32,
        pgno_ae: u32,
        pgno_fdp_parent: u32,
        cpg_primary: u32,
        page_flags: u32,
    },
    /// A tree created within a single extent.
    CreateSingleExtentFdp {
        page: PageFields,
        objid_fdp: u32,
        pgno_fdp_parent: u32,
        cpg_primary: u32,
        page_flags: u32,
    },
    /// A single-extent tree converted to multiple extents (`ConvertFDP2`).
    ConvertFdp {
        page: PageFields,
        objid_fdp: u32,
        pgno_oe: u32,
        pgno_ae: u32,
        pgno_fdp_parent: u32,
        pgno_secondary_first: u32,
        cpg_primary: u32,
        cpg_secondary: u32,
        avail_bitmap: u32,
        page_flags: u32,
    },
    /// A page split (`Split2`).
    Split(SplitFields<'b>),
    /// A page merge (`Merge2`).
    Merge(MergeFields<'b>),
    /// A node inserted at a line.
    Insert {
        node: NodeFields,
        prefix_size: u16,
        key: &'b [u8],
        data: &'b [u8],
    },
    /// A deleted node undeleted with its key and data.
    FlagInsert {
        node: NodeFields,
        key: &'b [u8],
        data: &'b [u8],
    },
    /// A deleted node undeleted with new data.
    FlagInsertAndReplaceData {
        node: NodeFields,
        rceid_replace: u32,
        key: &'b [u8],
        data: &'b [u8],
    },
    /// A node flagged deleted.
    FlagDelete { node: NodeFields },
    /// A node removed.
    Delete { node: NodeFields },
    /// A node's data replaced: whole (`Replace`) or as differences
    /// (`ReplaceD`, `diff2` saying which difference format).
    Replace {
        node: NodeFields,
        diff: bool,
        diff2: bool,
        old_size: u16,
        new_size: u16,
        data: &'b [u8],
    },
    /// The before image of a versioned operation on a page written before
    /// its transaction ended.
    UndoInfo {
        node: NodeFields,
        bookmark_key: &'b [u8],
        bookmark_data: &'b [u8],
        oper: u16,
        max_size: i16,
        delta: i16,
        data: &'b [u8],
    },
    /// A versioned operation undone (rollback).
    Undo {
        node: NodeFields,
        bookmark_key: &'b [u8],
        bookmark_data: &'b [u8],
        oper: u16,
        level: u8,
    },
    /// An escrow update: `delta` added at `offset` of a node's data.
    Delta {
        node: NodeFields,
        bookmark_key: &'b [u8],
        bookmark_data: &'b [u8],
        delta: i64,
        offset: u16,
        wide: bool,
    },
    /// A page's external header (tag 0) set.
    SetExternalHeader { node: NodeFields, data: &'b [u8] },
    /// A tree emptied and its pages freed.
    EmptyTree { node: NodeFields, pages: &'b [u8] },
    /// A page newly allocated to a tree.
    NewPage {
        procid: u16,
        dbid: u8,
        pgno: u32,
        objid: u32,
        dbtime_after: u64,
    },
    /// The database file grown to `pgno_last` pages.
    ExtendDb { dbid: u8, pgno_last: u32 },
    /// Database version set.
    SetDbVersion { dbid: u8 },
    /// Any other type: delimited, not decoded.
    Other(RecordType),
}

/// The field at `at` of a fixed part already checked to be there.
struct Fixed<'b>(&'b [u8]);

impl Fixed<'_> {
    fn u8(&self, at: usize) -> u8 {
        u8_at(self.0, at).unwrap_or_default()
    }
    fn u16(&self, at: usize) -> u16 {
        u16_at(self.0, at).unwrap_or_default()
    }
    fn u32(&self, at: usize) -> u32 {
        u32_at(self.0, at).unwrap_or_default()
    }
    fn u64(&self, at: usize) -> u64 {
        u64_at(self.0, at).unwrap_or_default()
    }
    fn position(&self, at: usize) -> LogPosition {
        LogPosition::at(self.0, at).unwrap_or_default()
    }
    fn signature(&self, at: usize) -> Signature {
        Signature::at(self.0, at).unwrap_or(Signature {
            random: 0,
            created_raw: [0; 8],
            computer_name: [0; 16],
        })
    }
}

/// Variable parts, in order after the fixed part.
struct Parts<'b> {
    bytes: &'b [u8],
    at: usize,
}

impl<'b> Parts<'b> {
    fn take(&mut self, len: usize) -> Result<&'b [u8], String> {
        let part = slice_at(self.bytes, self.at, len).ok_or("record variable part cut short")?;
        self.at += len;
        Ok(part)
    }
}

/// A path stored as UTF-16 when `unicode`, else bytes.
fn path(bytes: &[u8], unicode: bool) -> String {
    if unicode {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .take_while(|&unit| unit != 0)
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        bytes
            .iter()
            .take_while(|&&byte| byte != 0)
            .map(|&byte| char::from(byte))
            .collect()
    }
}

impl<'b> RecordKind<'b> {
    /// Decode a whole record, its bytes exactly as its type and size fields
    /// delimit it.
    ///
    /// # Errors
    /// When the record type is unknown or its parts don't fit its bytes.
    #[allow(clippy::too_many_lines)]
    pub fn decode(bytes: &'b [u8]) -> Result<Self, String> {
        use RecordType as T;
        let expected = size(bytes)?;
        if expected != bytes.len() {
            return Err(format!(
                "record of {} bytes, its fields say {expected}",
                bytes.len()
            ));
        }
        let kind = RecordType::from_raw(bytes[0]).ok_or("unknown record type")?;
        let fixed = Fixed(bytes);
        let mut parts = Parts {
            bytes,
            at: kind.fixed_size(),
        };
        Ok(match kind {
            T::Nop => Self::Nop,
            T::Init => Self::Init { time: None },
            T::Init2 => Self::Init {
                time: Timestamp::at(bytes, LR + DBMS_PARAM),
            },
            T::Term | T::RecoveryQuit => Self::Term {
                kind,
                undo: fixed.position(1),
                redo_from: fixed.position(9),
                time: None,
            },
            T::Term2 | T::RecoveryQuit2 | T::RecoveryQuitKeepAttachments => Self::Term {
                kind,
                undo: fixed.position(1),
                redo_from: fixed.position(9),
                time: Timestamp::at(bytes, 18),
            },
            T::RecoveryUndo => Self::RecoveryUndo { time: None },
            T::RecoveryUndo2 => Self::RecoveryUndo {
                time: Timestamp::at(bytes, 1),
            },
            // Distributed transactions use a prepare phase that this
            // replay does not implement. Leave BeginDt with PrepCommit
            // and PrepRollback for the unsupported-record check.
            T::Begin | T::Begin0 => {
                let levels = fixed.u8(3);
                Self::Begin {
                    procid: fixed.u16(1),
                    level_from: levels & 0x0f,
                    levels: levels >> 4,
                    trx_begin0: (kind != T::Begin).then(|| fixed.u32(4)),
                }
            }
            T::Commit | T::Commit0 => Self::Commit {
                procid: fixed.u16(1),
                level_to: fixed.u8(3),
                trx_commit0: (kind == T::Commit0).then(|| fixed.u32(4)),
            },
            T::Rollback => Self::Rollback {
                procid: fixed.u16(1),
                levels: fixed.u8(3),
            },
            T::MacroBegin | T::MacroCommit | T::MacroAbort => Self::Macro {
                kind,
                procid: fixed.u16(1),
                dbtime: fixed.u64(3),
            },
            T::CreateDb => {
                let flags = fixed.u8(42);
                if flags & 0x04 != 0 {
                    parts.take(4)?;
                }
                let raw = parts.take(usize::from(fixed.u16(40)))?;
                Self::CreateDb {
                    procid: fixed.u16(1),
                    dbid: fixed.u8(3),
                    database_signature: fixed.signature(12),
                    path: path(raw, flags & 0x08 != 0),
                }
            }
            T::CreateDbFinish => Self::CreateDbFinish {
                procid: fixed.u16(1),
                dbid: fixed.u8(3),
            },
            T::AttachDb => {
                let raw = parts.take(usize::from(fixed.u16(72)))?;
                Self::AttachDb {
                    procid: fixed.u16(1),
                    dbid: fixed.u8(3),
                    consistent: fixed.position(8),
                    database_signature: fixed.signature(16),
                    log_signature: fixed.signature(16 + SIGNATURE_SIZE),
                    path: path(raw, fixed.u8(74) & 0x08 != 0),
                }
            }
            T::DetachDb => {
                let raw = parts.take(usize::from(fixed.u16(4)))?;
                Self::DetachDb {
                    procid: fixed.u16(1),
                    dbid: fixed.u8(3),
                    path: path(raw, fixed.u8(6) & 0x10 != 0),
                }
            }
            T::CreateMultipleExtentFdp => Self::CreateMultipleExtentFdp {
                page: PageFields::at(bytes),
                objid_fdp: fixed.u32(LRPAGE),
                pgno_oe: fixed.u32(LRPAGE + 4),
                pgno_ae: fixed.u32(LRPAGE + 8),
                pgno_fdp_parent: fixed.u32(LRPAGE + 12),
                cpg_primary: fixed.u32(LRPAGE + 16),
                page_flags: fixed.u32(LRPAGE + 20),
            },
            T::CreateSingleExtentFdp => Self::CreateSingleExtentFdp {
                page: PageFields::at(bytes),
                objid_fdp: fixed.u32(LRPAGE),
                pgno_fdp_parent: fixed.u32(LRPAGE + 4),
                cpg_primary: fixed.u32(LRPAGE + 8),
                page_flags: fixed.u32(LRPAGE + 12),
            },
            T::ConvertFdp2 => Self::ConvertFdp {
                page: PageFields::at(bytes),
                objid_fdp: fixed.u32(LRPAGE),
                pgno_oe: fixed.u32(LRPAGE + 4),
                pgno_ae: fixed.u32(LRPAGE + 8),
                pgno_fdp_parent: fixed.u32(LRPAGE + 12),
                pgno_secondary_first: fixed.u32(LRPAGE + 16),
                cpg_primary: fixed.u32(LRPAGE + 20),
                cpg_secondary: fixed.u32(LRPAGE + 24),
                avail_bitmap: fixed.u32(LRPAGE + 28),
                page_flags: fixed.u32(LRPAGE + 32),
            },
            T::Split2 => {
                let key_parent = parts.take(usize::from(fixed.u16(LRSPLIT - 2)))?;
                let prefix_split_old = parts.take(usize::from(fixed.u16(LRSPLIT - 6)))?;
                let prefix_split_new = parts.take(usize::from(fixed.u16(LRSPLIT - 4)))?;
                let before_image = parts.take(fixed.u32(LRSPLIT + 4) as usize)?;
                Self::Split(SplitFields {
                    page: PageFields::at(bytes),
                    pgno_new: fixed.u32(32),
                    pgno_right: fixed.u32(36),
                    dbtime_right_before: fixed.u64(40),
                    pgno_parent: fixed.u32(48),
                    dbtime_parent_before: fixed.u64(52),
                    pgno_fdp: fixed.u32(60),
                    objid_fdp: fixed.u32(64),
                    split_type: fixed.u8(68),
                    split_oper: fixed.u8(69),
                    iline_oper: fixed.u16(70),
                    iline_split: fixed.u16(72),
                    clines: fixed.u16(74),
                    new_page_flags: fixed.u32(76),
                    split_page_flags: fixed.u32(80),
                    unc_free_src: fixed.u16(84) as i16,
                    unc_free_dest: fixed.u16(86) as i16,
                    iline_prefix_split: fixed.u32(88) as i32,
                    iline_prefix_new: fixed.u32(92) as i32,
                    key_parent,
                    prefix_split_old,
                    prefix_split_new,
                    before_image,
                    before_image_flags: fixed.u32(LRSPLIT),
                })
            }
            T::Merge2 => {
                let key_parent_sep = parts.take(usize::from(fixed.u16(LRMERGE - 2)))?;
                let before_image = parts.take(fixed.u32(LRMERGE + 4) as usize)?;
                Self::Merge(MergeFields {
                    page: PageFields::at(bytes),
                    pgno_right: fixed.u32(32),
                    dbtime_right_before: fixed.u64(36),
                    pgno_left: fixed.u32(44),
                    dbtime_left_before: fixed.u64(48),
                    pgno_parent: fixed.u32(56),
                    dbtime_parent_before: fixed.u64(60),
                    pgno_fdp: fixed.u32(68),
                    objid_fdp: fixed.u32(72),
                    size_total: fixed.u16(76),
                    size_max_total: fixed.u16(78),
                    unc_free_dest: fixed.u16(80),
                    iline_merge: fixed.u16(82),
                    flags: fixed.u8(84),
                    merge_type: fixed.u8(85),
                    key_parent_sep,
                    before_image,
                    before_image_flags: fixed.u32(LRMERGE),
                })
            }
            T::Insert => {
                let suffix = usize::from(fixed.u16(LRNODE));
                let prefix = fixed.u16(LRNODE + 2);
                let key = parts.take(usize::from(prefix) + suffix)?;
                let data = parts.take(usize::from(fixed.u16(LRNODE + 4)))?;
                Self::Insert {
                    node: NodeFields::at(bytes),
                    prefix_size: prefix,
                    key,
                    data,
                }
            }
            T::FlagInsert => {
                let key = parts.take(usize::from(fixed.u16(LRNODE)))?;
                let data = parts.take(usize::from(fixed.u16(LRNODE + 2)))?;
                Self::FlagInsert {
                    node: NodeFields::at(bytes),
                    key,
                    data,
                }
            }
            T::FlagInsertAndReplaceData => {
                let key = parts.take(usize::from(fixed.u16(LRNODE)))?;
                let data = parts.take(usize::from(fixed.u16(LRNODE + 2)))?;
                Self::FlagInsertAndReplaceData {
                    node: NodeFields::at(bytes),
                    rceid_replace: fixed.u32(LRNODE + 4),
                    key,
                    data,
                }
            }
            T::FlagDelete => Self::FlagDelete {
                node: NodeFields::at(bytes),
            },
            T::Delete => Self::Delete {
                node: NodeFields::at(bytes),
            },
            T::Replace | T::ReplaceD => {
                let raw = fixed.u16(LRNODE);
                let data = parts.take(usize::from(raw & 0x7fff))?;
                Self::Replace {
                    node: NodeFields::at(bytes),
                    diff: kind == T::ReplaceD,
                    diff2: raw & 0x8000 != 0,
                    old_size: fixed.u16(LRNODE + 2),
                    new_size: fixed.u16(LRNODE + 4),
                    data,
                }
            }
            T::UndoInfo => {
                let bookmark_key = parts.take(usize::from(fixed.u16(LRNODE)))?;
                let bookmark_data = parts.take(usize::from(fixed.u16(LRNODE + 2)))?;
                let data = parts.take(usize::from(fixed.u16(LRNODE + 10)))?;
                Self::UndoInfo {
                    node: NodeFields::at(bytes),
                    bookmark_key,
                    bookmark_data,
                    oper: fixed.u16(LRNODE + 4),
                    max_size: fixed.u16(LRNODE + 6) as i16,
                    delta: fixed.u16(LRNODE + 8) as i16,
                    data,
                }
            }
            T::Undo => {
                let bookmark_key = parts.take(usize::from(fixed.u16(LRNODE)))?;
                let bookmark_data = parts.take(usize::from(fixed.u16(LRNODE + 2)))?;
                Self::Undo {
                    node: NodeFields::at(bytes),
                    bookmark_key,
                    bookmark_data,
                    oper: fixed.u16(LRNODE + 4),
                    level: fixed.u8(LRNODE + 6),
                }
            }
            T::Delta | T::Delta64 => {
                let wide = kind == T::Delta64;
                let offset_at = if wide { LRNODE + 12 } else { LRNODE + 8 };
                let delta = if wide {
                    fixed.u64(LRNODE + 4) as i64
                } else {
                    i64::from(fixed.u32(LRNODE + 4) as i32)
                };
                let bookmark_key = parts.take(usize::from(fixed.u16(LRNODE)))?;
                let bookmark_data = parts.take(usize::from(fixed.u16(LRNODE + 2)))?;
                Self::Delta {
                    node: NodeFields::at(bytes),
                    bookmark_key,
                    bookmark_data,
                    delta,
                    offset: fixed.u16(offset_at),
                    wide,
                }
            }
            T::SetExternalHeader => Self::SetExternalHeader {
                node: NodeFields::at(bytes),
                data: parts.take(usize::from(fixed.u16(LRNODE)))?,
            },
            T::EmptyTree => Self::EmptyTree {
                node: NodeFields::at(bytes),
                pages: parts.take(usize::from(fixed.u16(LRNODE)))?,
            },
            T::NewPage => Self::NewPage {
                procid: fixed.u16(1),
                dbid: fixed.u8(3),
                pgno: fixed.u32(4),
                objid: fixed.u32(8),
                dbtime_after: fixed.u64(12),
            },
            T::ExtendDb => {
                // LREXTENDDB stores both fields in the variable part of
                // LRIGNORED. Its five-byte header alone is insufficient.
                let extension = Fixed(parts.take(5)?);
                Self::ExtendDb {
                    dbid: extension.u8(0),
                    pgno_last: extension.u32(1),
                }
            }
            T::SetDbVersion => Self::SetDbVersion { dbid: fixed.u8(1) },
            other => Self::Other(other),
        })
    }
}

/// A record and where it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record<'a> {
    /// Its position: that of its first byte, or of its first fragment.
    pub position: LogPosition,
    /// Its bytes (assembled when it was fragmented).
    pub bytes: Cow<'a, [u8]>,
}

impl Record<'_> {
    /// Its type.
    #[must_use]
    pub fn record_type(&self) -> Option<RecordType> {
        self.bytes.first().copied().and_then(RecordType::from_raw)
    }

    /// Its fields.
    ///
    /// # Errors
    /// When they don't fit its bytes.
    pub fn kind(&self) -> Result<RecordKind<'_>, String> {
        RecordKind::decode(&self.bytes)
    }
}

impl std::fmt::Display for RecordKind<'_> {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let node = |f: &mut std::fmt::Formatter<'_>, name: &str, n: &NodeFields| {
            let p = &n.page;
            write!(
                f,
                "{name} procid {} dbid {} page {} line {} dbtime {:#x}<-{:#x} trx {:#x} level {} \
                 flags {:#04x} rceid {} fdp {} objid {}",
                p.procid,
                p.dbid,
                p.pgno,
                p.iline,
                p.dbtime,
                p.dbtime_before,
                p.trx_begin0,
                p.level,
                p.flags,
                n.rceid,
                n.pgno_fdp,
                n.objid_fdp
            )
        };
        match self {
            Self::Nop => f.write_str("Nop"),
            Self::Init { time } => write!(f, "Init {time:?}"),
            Self::Term {
                kind,
                undo,
                redo_from,
                ..
            } => write!(f, "{kind} undo {undo} redo from {redo_from}"),
            Self::RecoveryUndo { .. } => f.write_str("RecoveryUndo"),
            Self::Begin {
                procid,
                level_from,
                levels,
                trx_begin0,
            } => write!(
                f,
                "Begin procid {procid} from level {level_from} +{levels} trx {trx_begin0:x?}"
            ),
            Self::Commit {
                procid,
                level_to,
                trx_commit0,
            } => write!(
                f,
                "Commit procid {procid} to level {level_to} trx {trx_commit0:x?}"
            ),
            Self::Rollback { procid, levels } => {
                write!(f, "Rollback procid {procid} levels {levels}")
            }
            Self::Macro {
                kind,
                procid,
                dbtime,
            } => write!(f, "{kind} procid {procid} dbtime {dbtime:#x}"),
            Self::CreateDb {
                dbid,
                path,
                database_signature,
                ..
            } => write!(f, "CreateDb dbid {dbid} {path} ({database_signature})"),
            Self::CreateDbFinish { dbid, .. } => write!(f, "CreateDbFinish dbid {dbid}"),
            Self::AttachDb {
                dbid,
                path,
                consistent,
                ..
            } => write!(f, "AttachDb dbid {dbid} {path} consistent {consistent}"),
            Self::DetachDb { dbid, path, .. } => write!(f, "DetachDb dbid {dbid} {path}"),
            Self::CreateMultipleExtentFdp {
                page,
                objid_fdp,
                pgno_oe,
                pgno_ae,
                pgno_fdp_parent,
                cpg_primary,
                page_flags,
            } => write!(
                f,
                "CreateMultipleExtentFdp procid {} page {} dbtime {:#x} objid {objid_fdp} oe \
                 {pgno_oe} ae {pgno_ae} parent {pgno_fdp_parent} pages {cpg_primary} flags \
                 {page_flags:#x}",
                page.procid, page.pgno, page.dbtime
            ),
            Self::CreateSingleExtentFdp {
                page,
                objid_fdp,
                pgno_fdp_parent,
                cpg_primary,
                page_flags,
            } => write!(
                f,
                "CreateSingleExtentFdp procid {} page {} dbtime {:#x} objid {objid_fdp} parent \
                 {pgno_fdp_parent} pages {cpg_primary} flags {page_flags:#x}",
                page.procid, page.pgno, page.dbtime
            ),
            Self::ConvertFdp {
                page, objid_fdp, ..
            } => write!(
                f,
                "ConvertFdp procid {} page {} dbtime {:#x} objid {objid_fdp}",
                page.procid, page.pgno, page.dbtime
            ),
            Self::Split(s) => write!(
                f,
                "Split procid {} page {} new {} right {} parent {} dbtime {:#x}<-{:#x} type {} \
                 oper {} line oper {} split {} lines {} key parent {} prefix old {} new {} before \
                 image {} ({:#x})",
                s.page.procid,
                s.page.pgno,
                s.pgno_new,
                s.pgno_right,
                s.pgno_parent,
                s.page.dbtime,
                s.page.dbtime_before,
                s.split_type,
                s.split_oper,
                s.iline_oper,
                s.iline_split,
                s.clines,
                s.key_parent.len(),
                s.prefix_split_old.len(),
                s.prefix_split_new.len(),
                s.before_image.len(),
                s.before_image_flags
            ),
            Self::Merge(m) => write!(
                f,
                "Merge procid {} page {} left {} right {} parent {} dbtime {:#x}<-{:#x} type {} \
                 line {} flags {:#x} sep {} before image {}",
                m.page.procid,
                m.page.pgno,
                m.pgno_left,
                m.pgno_right,
                m.pgno_parent,
                m.page.dbtime,
                m.page.dbtime_before,
                m.merge_type,
                m.iline_merge,
                m.flags,
                m.key_parent_sep.len(),
                m.before_image.len()
            ),
            Self::Insert {
                node: n,
                prefix_size,
                key,
                data,
            } => {
                node(f, "Insert", n)?;
                write!(f, " key {}+{} data {}", prefix_size, key.len(), data.len())
            }
            Self::FlagInsert { node: n, key, data } => {
                node(f, "FlagInsert", n)?;
                write!(f, " key {} data {}", key.len(), data.len())
            }
            Self::FlagInsertAndReplaceData {
                node: n, key, data, ..
            } => {
                node(f, "FlagInsertAndReplaceData", n)?;
                write!(f, " key {} data {}", key.len(), data.len())
            }
            Self::FlagDelete { node: n } => node(f, "FlagDelete", n),
            Self::Delete { node: n } => node(f, "Delete", n),
            Self::Replace {
                node: n,
                diff,
                old_size,
                new_size,
                data,
                ..
            } => {
                node(f, if *diff { "ReplaceD" } else { "Replace" }, n)?;
                write!(f, " {old_size}->{new_size} bytes, {} logged", data.len())
            }
            Self::UndoInfo {
                node: n,
                oper,
                data,
                ..
            } => {
                node(f, "UndoInfo", n)?;
                write!(f, " oper {oper} before image {}", data.len())
            }
            Self::Undo { node: n, oper, .. } => {
                node(f, "Undo", n)?;
                write!(f, " oper {oper}")
            }
            Self::Delta {
                node: n,
                delta,
                offset,
                ..
            } => {
                node(f, "Delta", n)?;
                write!(f, " {delta:+} at {offset}")
            }
            Self::SetExternalHeader { node: n, data } => {
                node(f, "SetExternalHeader", n)?;
                write!(f, " {} bytes", data.len())
            }
            Self::EmptyTree { node: n, pages } => {
                node(f, "EmptyTree", n)?;
                write!(f, " {} bytes of pages", pages.len())
            }
            Self::NewPage {
                procid,
                dbid,
                pgno,
                objid,
                dbtime_after,
            } => write!(
                f,
                "NewPage procid {procid} dbid {dbid} page {pgno} objid {objid} dbtime \
                 {dbtime_after:#x}"
            ),
            Self::ExtendDb { dbid, pgno_last } => {
                write!(f, "ExtendDb dbid {dbid} last page {pgno_last}")
            }
            Self::SetDbVersion { dbid } => write!(f, "SetDbVersion dbid {dbid}"),
            Self::Other(kind) => write!(f, "{kind}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_sizes_match_esent() {
        // static_asserts of logapi.hxx, and sizes of the packed structures.
        assert_eq!(RecordType::Delta.fixed_size(), 54);
        assert_eq!(RecordType::Delta64.fixed_size(), 58);
        assert_eq!(RecordType::Insert.fixed_size(), 50);
        assert_eq!(RecordType::Split2.fixed_size(), 110);
        assert_eq!(RecordType::Merge2.fixed_size(), 96);
        assert_eq!(RecordType::Init2.fixed_size(), 576);
        assert_eq!(RecordType::Term2.fixed_size(), 26);
    }

    #[test]
    fn sizes_add_the_variable_parts() {
        // An insert: 2-byte suffix, 1-byte prefix, 3 bytes of data.
        let mut insert = vec![0u8; 50];
        insert[0] = RecordType::Insert as u8;
        insert[44] = 2;
        insert[46] = 1;
        insert[48] = 3;
        insert.extend([b'p', b'a', b'b', 1, 2, 3]);
        assert_eq!(size(&insert), Ok(56));
        match RecordKind::decode(&insert).unwrap() {
            RecordKind::Insert {
                prefix_size,
                key,
                data,
                ..
            } => {
                assert_eq!(prefix_size, 1);
                assert_eq!(key, b"pab");
                assert_eq!(data, [1, 2, 3]);
            }
            other => panic!("{other:?}"),
        }
        // A replace's size has a flag in its top bit.
        let mut replace = vec![0u8; 50];
        replace[0] = RecordType::ReplaceD as u8;
        replace[44..46].copy_from_slice(&0x8002u16.to_le_bytes());
        replace.extend([9, 9]);
        assert_eq!(size(&replace), Ok(52));
    }

    #[test]
    fn large_combined_lengths_are_rejected_even_on_32_bit_readers() {
        for (kind, short, long) in [
            (RecordType::Split2, LRSPLIT - 2, LRSPLIT + 4),
            (RecordType::Merge2, LRMERGE - 2, LRMERGE + 4),
            (RecordType::PageMove, LRPAGE + 56, LRPAGE + 60),
        ] {
            let mut record = vec![0; kind.fixed_size()];
            record[0] = kind as u8;
            record[short] = 1;
            record[long..long + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            // Wrapping the two sizes to zero would accept just the fixed
            // fields and treat the payload as additional records.
            assert!(RecordKind::decode(&record).is_err(), "{kind}");
        }
    }

    #[test]
    fn unknown_obsolete_and_short_records_are_errors() {
        assert!(size(&[200]).is_err());
        assert!(size(&[RecordType::SlvSpaceObsolete as u8]).is_err());
        assert!(size(&[RecordType::Insert as u8, 0, 0]).is_err());
        assert!(size(&[]).is_err());
        // A record shorter than its fields say doesn't decode.
        let mut insert = vec![0u8; 50];
        insert[0] = RecordType::Insert as u8;
        insert[48] = 3;
        assert!(RecordKind::decode(&insert).is_err());
    }

    #[test]
    fn an_extension_requires_a_database_id_and_last_page() {
        let mut record = vec![RecordType::ExtendDb as u8, 5, 0, 0, 0, 1, 42, 0, 0, 0];
        assert!(matches!(
            RecordKind::decode(&record),
            Ok(RecordKind::ExtendDb {
                dbid: 1,
                pgno_last: 42
            })
        ));
        for len in 0..5 {
            record[1] = len;
            assert!(RecordKind::decode(&record[..LRIGNORED + usize::from(len)]).is_err());
        }
    }

    #[test]
    fn a_distributed_begin_cannot_be_replayed_as_a_local_transaction() {
        let begin = [RecordType::BeginDt as u8, 3, 0, 0x10, 1, 0, 0, 0];
        assert!(matches!(
            RecordKind::decode(&begin),
            Ok(RecordKind::Other(RecordType::BeginDt))
        ));
    }

    #[test]
    fn transactions_decode() {
        let begin = [RecordType::Begin0 as u8, 3, 0, 0x10, 1, 0, 0, 0];
        assert_eq!(
            RecordKind::decode(&begin).unwrap(),
            RecordKind::Begin {
                procid: 3,
                level_from: 0,
                levels: 1,
                trx_begin0: Some(1)
            }
        );
    }
}
