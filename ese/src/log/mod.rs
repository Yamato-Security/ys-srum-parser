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

//! ESE transaction logs: the checkpoint file (`<base>.chk`), the log files
//! (`<base>.log`, `<base>XXXXX.log`, `<base>XXXXXXXX.log`) and the records
//! they hold. Read from Microsoft's open-source ESE (`log.hxx`,
//! `logapi.hxx`, `logread.cxx`).
//!
//! Only the format ESE writes from Windows 8 and Windows Server 2012 on
//! (log format version 8: 4 KiB segments, each with its own checksum) is
//! read. Windows 7 and older write version 7 (`LRCHECKSUM` records, 512-byte
//! sectors): such a file is refused with [`LogError::UnsupportedVersion`].
//!
//! Every reader returns an error rather than panicking on damaged input, and
//! nothing is guessed: a segment whose checksum doesn't match ends the
//! readable part of its file (as in ESE, a torn write at the end of the
//! current log is expected after a crash), and a damaged record stops the
//! reading of its file with the reason.

mod checkpoint;
mod file;
pub(crate) mod record;
pub(crate) mod set;

pub use checkpoint::Checkpoint;
pub use file::{LogFile, LogFileHeader, RecordItem, SegmentState, Segments};
pub use record::{Record, RecordKind, RecordType};
pub use set::{LogName, LogSet, MAX_LOG_BYTES};

use crate::bytes::{array_at, u16_at, u32_at, u64_at};

/// Bytes of a log file sector (a segment) in log format version 8.
pub const SEGMENT_SIZE: usize = 4096;
/// Bytes of the log file header and of the checkpoint file header.
pub(crate) const HEADER_SIZE: usize = 4096;
/// Bytes of the attached database list in a log file or checkpoint header.
const ATTACH_SIZE: usize = 2048;
/// File types, at offset 667 of database, log and checkpoint headers.
pub(crate) const FILE_TYPE_OFFSET: usize = 667;
pub(crate) const FILE_TYPE_LOG: u32 = 3;
pub(crate) const FILE_TYPE_CHECKPOINT: u32 = 4;

/// Why a log file, a checkpoint file or a set of them can't be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogError {
    /// Shorter than its header or than it says it is (bytes found, needed).
    TooShort {
        /// Bytes found.
        found: usize,
        /// Bytes needed.
        needed: usize,
    },
    /// Not a log or checkpoint file (the file type found).
    WrongFileType(u32),
    /// The header checksum doesn't match.
    HeaderChecksum {
        /// Stored in the header.
        stored: u32,
        /// Computed over the header.
        computed: u32,
    },
    /// A log format this crate doesn't read: (major, minor, update major,
    /// update minor).
    UnsupportedVersion(LogVersion),
    /// A header field out of range, with its name and value.
    BadHeader(String),
    /// A damaged record or segment, at a position.
    Corrupt {
        /// Where.
        at: LogPosition,
        /// What is wrong.
        reason: String,
    },
    /// The logs don't fit together or don't belong to the database.
    Mismatch(String),
}

impl std::fmt::Display for LogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort { found, needed } => {
                write!(f, "{found} bytes, {needed} needed")
            }
            Self::WrongFileType(kind) => write!(f, "file type {kind}, not a log or checkpoint"),
            Self::HeaderChecksum { stored, computed } => write!(
                f,
                "header checksum mismatch: stored 0x{stored:08x}, computed 0x{computed:08x}"
            ),
            Self::UnsupportedVersion(version) => write!(
                f,
                "log format version {version} is not supported (only version 8, written from \
                 Windows 8 and Windows Server 2012 on, is read)"
            ),
            Self::BadHeader(what) => write!(f, "bad header: {what}"),
            Self::Corrupt { at, reason } => write!(f, "{at}: {reason}"),
            Self::Mismatch(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for LogError {}

/// A position in the log stream (`LGPOS`): generation, sector, byte in the
/// sector. Positions order as the log was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LogPosition {
    /// The log generation (the file's number).
    pub generation: u32,
    /// The sector in the file.
    pub sector: u16,
    /// The byte in the sector.
    pub offset: u16,
}

impl LogPosition {
    /// The position stored at `at` (`ib`, `isec`, `lGeneration`).
    pub(crate) fn at(bytes: &[u8], at: usize) -> Option<Self> {
        Some(Self {
            offset: u16_at(bytes, at)?,
            sector: u16_at(bytes, at + 2)?,
            generation: u32_at(bytes, at + 4)?,
        })
    }

    /// Whether it is unset (all zeros).
    #[must_use]
    pub fn is_null(&self) -> bool {
        *self == Self::default()
    }
}

impl std::fmt::Display for LogPosition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // As ESE prints it: (generation,sector,byte) in hex.
        write!(
            f,
            "({:08X},{:04X},{:04X})",
            self.generation, self.sector, self.offset
        )
    }
}

/// A log time (`LOGTIME`) with its milliseconds and whether it is UTC (ESE
/// writes UTC from Windows Vista on).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp {
    /// The date and time to the second.
    pub time: crate::LogTime,
    /// Milliseconds, 0 to 999.
    pub millisecond: u16,
    /// Whether the time is UTC rather than local.
    pub utc: bool,
}

impl Timestamp {
    /// The log time at `at`, or `None` when unset.
    pub(crate) fn at(bytes: &[u8], at: usize) -> Option<Self> {
        let raw = array_at::<8>(bytes, at)?;
        let time = crate::LogTime::from_raw(raw)?;
        Some(Self {
            time,
            millisecond: u16::from(raw[6] >> 1) | (u16::from((raw[7] >> 1) & 0x7) << 7),
            utc: raw[6] & 1 != 0,
        })
    }
}

impl Timestamp {
    /// Its `LOGTIME` bytes.
    #[must_use]
    pub fn to_raw(&self) -> [u8; 8] {
        let t = self.time;
        [
            t.second,
            t.minute,
            t.hour,
            t.day,
            t.month,
            (t.year.saturating_sub(1900)) as u8,
            ((self.millisecond & 0x7f) as u8) << 1 | u8::from(self.utc),
            (((self.millisecond >> 7) & 0x7) as u8) << 1,
        ]
    }
}

impl std::fmt::Display for Timestamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let t = self.time;
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}{}",
            t.year,
            t.month,
            t.day,
            t.hour,
            t.minute,
            t.second,
            self.millisecond,
            if self.utc { " UTC" } else { "" }
        )
    }
}

/// A signature (`SIGNATURE`): a random number, a creation time and the
/// computer name. A database and the logs that change it carry the same log
/// signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature {
    /// The random number.
    pub random: u32,
    /// The raw creation time (`LOGTIME`).
    pub created_raw: [u8; 8],
    /// The computer name, NUL-padded (empty from Windows Vista on).
    pub computer_name: [u8; 16],
}

/// Bytes of a signature.
pub(crate) const SIGNATURE_SIZE: usize = 28;

impl Signature {
    pub(crate) fn at(bytes: &[u8], at: usize) -> Option<Self> {
        Some(Self {
            random: u32_at(bytes, at)?,
            created_raw: array_at(bytes, at + 4)?,
            computer_name: array_at(bytes, at + 12)?,
        })
    }

    /// When it was created.
    #[must_use]
    pub fn created(&self) -> Option<Timestamp> {
        Timestamp::at(&self.created_raw, 0)
    }

    /// Whether it is set (ESE leaves unset signatures zeroed).
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.random != 0 || self.created_raw != [0; 8]
    }
}

impl std::fmt::Display for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "random 0x{:08x}", self.random)?;
        if let Some(created) = self.created() {
            write!(f, ", created {created}")?;
        }
        let name: String = self
            .computer_name
            .iter()
            .take_while(|&&byte| byte != 0)
            .map(|&byte| char::from(byte))
            .collect();
        if !name.is_empty() {
            write!(f, ", computer {name}")?;
        }
        Ok(())
    }
}

/// A log format version: major, minor (4000 or 3704), update major and
/// update minor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LogVersion {
    /// Major version: 7 (Windows 7 and older) or 8.
    pub major: u32,
    /// Minor version, deprecated: 3704 or 4000.
    pub minor: u32,
    /// Update major.
    pub update_major: u32,
    /// Update minor.
    pub update_minor: u32,
}

impl std::fmt::Display for LogVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.major, self.minor, self.update_major, self.update_minor
        )
    }
}

/// A database attached to the log stream, as a log or checkpoint header
/// lists it (`ATTACHINFO`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// The database's number in the log stream: log records name it.
    pub dbid: u8,
    /// The database time when it was attached or the header written.
    pub database_time: u64,
    /// The last object identifier handed out.
    pub last_object_id: u32,
    /// Where it was attached.
    pub attached_at: LogPosition,
    /// Where it was last consistent.
    pub consistent_at: LogPosition,
    /// The database's signature.
    pub database_signature: Signature,
    /// Its path when attached.
    pub path: String,
}

/// Bytes of an attachment before its path.
const ATTACHMENT_FIXED_SIZE: usize = 64;
const ATTACHMENT_UNICODE: u8 = 0x20;

/// The attached databases of a header's attachment list: entries until a
/// zero database number.
pub(crate) fn attachments(bytes: &[u8]) -> Result<Vec<Attachment>, String> {
    let list = bytes
        .get(..ATTACH_SIZE.min(bytes.len()))
        .unwrap_or_default();
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(&dbid) = list.get(at) {
        if dbid == 0 {
            return Ok(found);
        }
        let cut = || format!("attachment list entry at {at} cut short");
        let flags = list.get(at + 1).copied().ok_or_else(cut)?;
        let names = usize::from(u16_at(list, at + 2).ok_or_else(cut)?);
        let end = at + ATTACHMENT_FIXED_SIZE + names;
        let entry = list.get(at..end).ok_or_else(cut)?;
        let path_bytes = &entry[ATTACHMENT_FIXED_SIZE..];
        let path = if flags & ATTACHMENT_UNICODE != 0 {
            let units: Vec<u16> = path_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .take_while(|&unit| unit != 0)
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            path_bytes
                .iter()
                .take_while(|&&byte| byte != 0)
                .map(|&byte| char::from(byte))
                .collect()
        };
        found.push(Attachment {
            dbid,
            database_time: u64_at(entry, 4).ok_or_else(cut)?,
            last_object_id: u32_at(entry, 12).ok_or_else(cut)?,
            attached_at: LogPosition::at(entry, 20).ok_or_else(cut)?,
            consistent_at: LogPosition::at(entry, 28).ok_or_else(cut)?,
            database_signature: Signature::at(entry, 36).ok_or_else(cut)?,
            path,
        });
        at = end;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_order_by_generation_then_sector_then_byte() {
        let a = LogPosition {
            generation: 1,
            sector: 9,
            offset: 9,
        };
        let b = LogPosition {
            generation: 2,
            sector: 0,
            offset: 0,
        };
        assert!(a < b);
        assert_eq!(b.to_string(), "(00000002,0000,0000)");
        assert_eq!(
            LogPosition::at(&[5, 0, 1, 0, 3, 0, 0, 0], 0),
            Some(LogPosition {
                generation: 3,
                sector: 1,
                offset: 5
            })
        );
    }

    #[test]
    fn timestamps_keep_milliseconds_and_utc() {
        // 999 ms: low 7 bits 0x67, high 3 bits 7; UTC.
        let raw = [5, 4, 3, 2, 11, 126, (0x67 << 1) | 1, 7 << 1];
        let time = Timestamp::at(&raw, 0).unwrap();
        assert_eq!(time.millisecond, 999);
        assert!(time.utc);
        assert_eq!(time.to_string(), "2026-11-02 03:04:05.999 UTC");
        assert_eq!(Timestamp::at(&[0; 8], 0), None);
    }

    #[test]
    fn attachment_lists_end_at_a_zero_dbid() {
        let mut list = vec![0u8; ATTACH_SIZE];
        list[0] = 1;
        list[1] = ATTACHMENT_UNICODE;
        list[2] = 4;
        list[4] = 0x10; // database time
        list[ATTACHMENT_FIXED_SIZE..ATTACHMENT_FIXED_SIZE + 4].copy_from_slice(b"a\0b\0");
        let found = attachments(&list).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].dbid, 1);
        assert_eq!(found[0].database_time, 0x10);
        assert_eq!(found[0].path, "ab");
        // An entry running past the list is an error, not a panic.
        let mut list = vec![0u8; ATTACH_SIZE];
        list[0] = 1;
        list[2..4].copy_from_slice(&0xffffu16.to_le_bytes());
        assert!(attachments(&list).is_err());
    }
}
