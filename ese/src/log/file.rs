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

//! A log file: its header (`LGFILEHDR`), then 4 KiB segments, each a
//! segment header (`LGSEGHDR`: a checksum, the segment's own position, a
//! time) and records. A record too large for the rest of its segment is cut
//! into fragments (`lrtypFragmentBegin`, `lrtypFragment`); a segment's
//! unused tail is filled with NOPs. Records never span files.
//!
//! Which segments hold data follows ESE's `ErrLGCheckReadLastLogRecordFF`:
//! segments are checked in order; one whose checksum fails but verifies as
//! a copy of the segment before it (the "shadow" ESE writes after a partly
//! filled segment), one zero-filled, or one with an older position (left
//! from an earlier use of the file) is empty and ends the data. A damaged
//! segment is replaced by its shadow in the next sector when that holds a
//! valid copy; otherwise, and when a valid segment follows an empty one, the
//! file is corrupt.

use std::borrow::Cow;

use super::record::{self, RecordType};
use super::{
    Attachment, FILE_TYPE_LOG, FILE_TYPE_OFFSET, HEADER_SIZE, LogError, LogPosition, LogVersion,
    SEGMENT_SIZE, Signature, Timestamp, attachments,
};
use crate::bytes::{u16_at, u32_at};
use crate::checksum;

/// Header field offsets (`LGFILEHDR_FIXED`).
const GENERATION: usize = 4;
const SECTOR_SIZE: usize = 8;
const HEADER_SECTORS: usize = 10;
const FILE_SECTORS: usize = 12;
const PAGE_SIZE: usize = 14;
const CREATED: usize = 16;
const PREVIOUS_CREATED: usize = 24;
const MAJOR: usize = 32;
const MINOR: usize = 36;
const UPDATE_MAJOR: usize = 40;
const SIGNATURE: usize = 44;
const FLAGS: usize = 639;
const CHECKPOINT: usize = 640;
const UPDATE_MINOR: usize = 648;
const PREVIOUS_SEGMENTS_CHECKSUM: usize = 653;
const ENGINE_FORMAT_VERSION: usize = 661;
const ATTACHMENTS: usize = 671;
/// `fLGCircularLoggingCurrent`.
const CIRCULAR_LOGGING: u8 = 0x02;
/// The only major version read, and the update from which unused segments
/// are zero-filled (`ulLGVersionUpdateMajor_ZeroFilled`).
const SUPPORTED_MAJOR: u32 = 8;
const ZERO_FILLED_UPDATE_MAJOR: u32 = 2;
/// Bytes of a segment header, and where in it the segment's position is.
pub(crate) const SEGMENT_HEADER_SIZE: usize = 40;
const SEGMENT_POSITION: usize = 8;
const SEGMENT_TIME: usize = 16;

/// A log file's header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFileHeader {
    /// The file's generation.
    pub generation: u32,
    /// Bytes per sector (4096).
    pub sector_size: u16,
    /// Sectors of the header.
    pub header_sectors: u16,
    /// Sectors of the whole file.
    pub file_sectors: u16,
    /// The database page size of the databases logged.
    pub page_size: u32,
    /// When the file was created.
    pub created: Option<Timestamp>,
    /// When the previous generation was created.
    pub previous_created: Option<Timestamp>,
    /// The log format version.
    pub version: LogVersion,
    /// The log signature: the same in every file of the stream, and in the
    /// header of every database it logs.
    pub signature: Signature,
    /// Whether circular logging was on.
    pub circular_logging: bool,
    /// The checkpoint when the file was created.
    pub checkpoint: LogPosition,
    /// The engine format version (`JET_ENGINEFORMATVERSION`) of the ESE that
    /// wrote it, for diagnostics.
    pub engine_format_version: u32,
    /// The databases attached when the file was created.
    pub attachments: Vec<Attachment>,
}

impl LogFileHeader {
    /// Parse and check a log file header.
    ///
    /// # Errors
    /// When it isn't a log file header, its checksum fails, or it describes
    /// a format this crate doesn't read.
    pub fn parse(bytes: &[u8]) -> Result<Self, LogError> {
        let header = bytes.get(..HEADER_SIZE).ok_or(LogError::TooShort {
            found: bytes.len(),
            needed: HEADER_SIZE,
        })?;
        let field = |at| u32_at(header, at).unwrap_or_default();
        let short = |at| u16_at(header, at).unwrap_or_default();
        let file_type = field(FILE_TYPE_OFFSET);
        if file_type != FILE_TYPE_LOG {
            return Err(LogError::WrongFileType(file_type));
        }
        let stored = field(0);
        let computed = checksum::header(header);
        if stored != computed {
            return Err(LogError::HeaderChecksum { stored, computed });
        }
        let version = LogVersion {
            major: field(MAJOR),
            minor: field(MINOR),
            update_major: field(UPDATE_MAJOR),
            update_minor: field(UPDATE_MINOR),
        };
        if version.major != SUPPORTED_MAJOR {
            return Err(LogError::UnsupportedVersion(version));
        }
        let parsed = Self {
            generation: field(GENERATION),
            sector_size: short(SECTOR_SIZE),
            header_sectors: short(HEADER_SECTORS),
            file_sectors: short(FILE_SECTORS),
            page_size: match short(PAGE_SIZE) {
                0 => 4096,
                size => u32::from(size),
            },
            created: Timestamp::at(header, CREATED),
            previous_created: Timestamp::at(header, PREVIOUS_CREATED),
            version,
            signature: Signature::at(header, SIGNATURE).unwrap_or(Signature {
                random: 0,
                created_raw: [0; 8],
                computer_name: [0; 16],
            }),
            circular_logging: header[FLAGS] & CIRCULAR_LOGGING != 0,
            checkpoint: LogPosition::at(header, CHECKPOINT).unwrap_or_default(),
            engine_format_version: field(ENGINE_FORMAT_VERSION),
            attachments: attachments(&header[ATTACHMENTS..]).map_err(LogError::BadHeader)?,
        };
        parsed.check()?;
        Ok(parsed)
    }

    fn check(&self) -> Result<(), LogError> {
        let bad = |what: String| Err(LogError::BadHeader(what));
        if usize::from(self.sector_size) != SEGMENT_SIZE {
            return bad(format!("sector size {}, expected 4096", self.sector_size));
        }
        if usize::from(self.header_sectors) * SEGMENT_SIZE < HEADER_SIZE {
            return bad(format!("{} header sectors", self.header_sectors));
        }
        // At least one data segment and the last (never used) sector.
        if self.file_sectors < self.header_sectors.saturating_add(2) {
            return bad(format!(
                "{} sectors in a file with {} header sectors",
                self.file_sectors, self.header_sectors
            ));
        }
        if self.generation == 0 || self.generation > i32::MAX as u32 {
            return bad(format!("generation {}", self.generation));
        }
        if ![2048, 4096, 8192, 16384, 32768].contains(&self.page_size) {
            return bad(format!("database page size {}", self.page_size));
        }
        Ok(())
    }

    /// Bytes the file should have.
    #[must_use]
    pub fn file_size(&self) -> usize {
        usize::from(self.file_sectors) * usize::from(self.sector_size)
    }

    fn zero_filled(&self) -> bool {
        self.version.update_major >= ZERO_FILLED_UPDATE_MAJOR
    }
}

/// What a segment of a log file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentState {
    /// Records, its checksum verified.
    Valid,
    /// Records, read from its shadow copy in the next sector (the segment
    /// itself is damaged: a torn write).
    FromShadow,
    /// A shadow copy of the segment before it: no new data.
    Shadow,
    /// Zero-filled: never written.
    Zeroed,
    /// Left from an earlier use of the file (an older position).
    Stale,
}

impl SegmentState {
    fn holds_data(self) -> bool {
        matches!(self, Self::Valid | Self::FromShadow)
    }
}

/// A log file, its header parsed and its segments checked.
#[derive(Debug, Clone)]
pub struct LogFile<'a> {
    /// The header.
    pub header: LogFileHeader,
    /// The state of every segment after the header, in order.
    pub segments: Vec<SegmentState>,
    bytes: &'a [u8],
    /// Segments read from their shadow copy, by sector.
    patched: Vec<(u16, &'a [u8])>,
}

impl<'a> LogFile<'a> {
    /// Parse a log file: its header and which segments hold data.
    ///
    /// # Errors
    /// When the header can't be used, the file is shorter than its header
    /// says, or a segment is damaged beyond what ESE itself repairs.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, LogError> {
        Self::from_header(bytes, LogFileHeader::parse(bytes)?)
    }

    /// Check the body only after the caller has identified the log stream.
    pub(super) fn from_header(bytes: &'a [u8], header: LogFileHeader) -> Result<Self, LogError> {
        let size = header.file_size();
        if bytes.len() < size {
            return Err(LogError::TooShort {
                found: bytes.len(),
                needed: size,
            });
        }
        let mut file = Self {
            header,
            segments: Vec::new(),
            bytes: &bytes[..size],
            patched: Vec::new(),
        };
        file.check_segments()?;
        Ok(file)
    }

    /// The file's generation.
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.header.generation
    }

    fn sector(&self, sector: u16) -> Option<&'a [u8]> {
        let start = usize::from(sector) * SEGMENT_SIZE;
        self.bytes.get(start..start + SEGMENT_SIZE)
    }

    fn position(&self, sector: u16) -> LogPosition {
        LogPosition {
            generation: self.header.generation,
            sector,
            offset: 0,
        }
    }

    /// Classify every segment, as ESE's `ErrLGCheckReadLastLogRecordFF`.
    fn check_segments(&mut self) -> Result<(), LogError> {
        let first = self.header.header_sectors;
        let last = self.header.file_sectors - 1;
        let mut empty_seen = false;
        for sector in first..last {
            let current = self.position(sector);
            let corrupt = |reason: &str| LogError::Corrupt {
                at: current,
                reason: reason.to_owned(),
            };
            let segment = self
                .sector(sector)
                .ok_or_else(|| corrupt("segment past the end of the file"))?;
            let state = if verifies(segment, sector) {
                let stored = segment_position(segment);
                if stored < current {
                    SegmentState::Stale
                } else if stored > current {
                    return Err(corrupt(&format!(
                        "segment holds position {stored}, a later one"
                    )));
                } else if empty_seen {
                    return Err(corrupt("a valid segment after the end of the data"));
                } else {
                    SegmentState::Valid
                }
            } else if sector != first && verifies(segment, sector - 1) {
                SegmentState::Shadow
            } else if self.header.zero_filled() && segment.iter().all(|&byte| byte == 0) {
                SegmentState::Zeroed
            } else if empty_seen {
                return Err(corrupt("a damaged segment after the end of the data"));
            } else {
                // A torn write: ESE uses the shadow copy in the next sector
                // if it is a valid copy of this segment.
                let shadow = self
                    .sector(sector + 1)
                    .filter(|shadow| {
                        verifies(shadow, sector) && segment_position(shadow) == current
                    })
                    .ok_or_else(|| {
                        corrupt("segment checksum mismatch, and no valid shadow copy follows")
                    })?;
                self.patched.push((sector, shadow));
                SegmentState::FromShadow
            };
            if !state.holds_data() {
                empty_seen = true;
            }
            self.segments.push(state);
        }
        Ok(())
    }

    /// The sector after the last segment holding data.
    fn data_end(&self) -> u16 {
        let first = self.header.header_sectors;
        let used = self
            .segments
            .iter()
            .take_while(|state| state.holds_data())
            .count();
        first + used as u16
    }

    /// The position just after the last segment holding data: no record of
    /// this file starts at or after it.
    #[must_use]
    pub fn end(&self) -> LogPosition {
        self.position(self.data_end())
    }

    /// When the segment at `sector` was started, if it holds data.
    #[must_use]
    pub fn segment_time(&self, sector: u16) -> Option<Timestamp> {
        let index = usize::from(sector.checked_sub(self.header.header_sectors)?);
        if !self.segments.get(index)?.holds_data() {
            return None;
        }
        Timestamp::at(self.segment_bytes(sector)?, SEGMENT_TIME)
    }

    fn segment_bytes(&self, sector: u16) -> Option<&'a [u8]> {
        match self.patched.iter().find(|(patched, _)| *patched == sector) {
            Some((_, shadow)) => Some(shadow),
            None => self.sector(sector),
        }
    }

    /// The XOR of the checksums of the segments holding data, which the
    /// next generation records (`checksumPrevLogAllSegments`).
    #[must_use]
    pub fn segments_checksum(&self) -> u64 {
        (self.header.header_sectors..self.data_end())
            .filter_map(|sector| self.segment_bytes(sector))
            .filter_map(|segment| crate::bytes::u64_at(segment, 0))
            .fold(0, |sum, checksum| sum ^ checksum)
    }

    /// The checksum of the previous generation's segments this file's
    /// header records (zero when not recorded).
    #[must_use]
    pub fn previous_segments_checksum(&self) -> u64 {
        crate::bytes::u64_at(self.bytes, PREVIOUS_SEGMENTS_CHECKSUM).unwrap_or_default()
    }

    /// The records, in order, each with its position.
    #[must_use]
    pub fn records(&self) -> Segments<'_, 'a> {
        Segments {
            file: self,
            sector: self.header.header_sectors,
            offset: SEGMENT_HEADER_SIZE,
            end: self.data_end(),
            failed: false,
            after: self.position(self.header.header_sectors),
        }
    }
}

/// Whether `segment` verifies as the segment of sector `sector`: ESE
/// checksums log segments as 4 KiB database pages numbered by their sector.
fn verifies(segment: &[u8], sector: u16) -> bool {
    checksum::verify_page(segment, u32::from(sector), false).is_none()
}

fn segment_position(segment: &[u8]) -> LogPosition {
    LogPosition::at(segment, SEGMENT_POSITION).unwrap_or_default()
}

/// A record read from a log file, with its position, or why it can't be.
pub type RecordItem<'a> = Result<(LogPosition, Cow<'a, [u8]>), LogError>;

/// The records of a log file: each with its position (that of its first
/// byte, or of its first fragment) and its bytes. Ends at the first damaged
/// record, with the error.
pub struct Segments<'f, 'a> {
    file: &'f LogFile<'a>,
    sector: u16,
    offset: usize,
    end: u16,
    failed: bool,
    /// Where the last record returned ended: ESE gives a record the
    /// position its reader stood at before reading it, the end of the
    /// record before (NOPs and segment headers in between don't move it),
    /// the start of the next segment when that record filled its segment.
    after: LogPosition,
}

impl<'a> Segments<'_, 'a> {
    /// The position just after the bytes read so far.
    fn position_after(&self) -> LogPosition {
        let (sector, offset) = if self.offset >= SEGMENT_SIZE {
            (self.sector + 1, 0)
        } else {
            (self.sector, self.offset as u16)
        };
        LogPosition {
            generation: self.file.header.generation,
            sector,
            offset,
        }
    }

    fn corrupt(&mut self, sector: u16, offset: usize, reason: String) -> LogError {
        self.failed = true;
        LogError::Corrupt {
            at: LogPosition {
                generation: self.file.header.generation,
                sector,
                offset: offset as u16,
            },
            reason,
        }
    }

    // One loop over the segment bytes, as ESE's `ErrLGIGetRecordAtPbNext`.
    #[allow(clippy::too_many_lines)]
    fn next_record(&mut self) -> Option<RecordItem<'a>> {
        // A record being assembled from fragments: its position, its total
        // size and the bytes so far.
        let mut fragment: Option<(LogPosition, usize, Vec<u8>)> = None;
        loop {
            if self.failed || self.sector >= self.end {
                // A record whose fragments don't all fit in the data was never
                // completely written: the end of the log, as in ESE.
                return None;
            }
            let sector = self.sector;
            let Some(segment) = self.file.segment_bytes(sector) else {
                let error = self.corrupt(sector, 0, "segment past the end of the file".into());
                return Some(Err(error));
            };
            if self.offset >= SEGMENT_SIZE {
                self.sector += 1;
                self.offset = SEGMENT_HEADER_SIZE;
                continue;
            }
            let at = self.offset;
            let position = self.after;
            let rest = &segment[at..];
            let kind = rest[0];
            match kind {
                record::LRTYP_NOP => {
                    // NOPs fill the segment's tail.
                    let nops = rest.iter().take_while(|&&byte| byte == 0).count();
                    self.offset += nops;
                }
                record::LRTYP_FRAGMENT_BEGIN => {
                    if fragment.is_some() {
                        let error = self.corrupt(
                            sector,
                            at,
                            "a fragmented record begins inside another".into(),
                        );
                        return Some(Err(error));
                    }
                    let (Some(total), Some(size)) = (u32_at(rest, 1), u16_at(rest, 5)) else {
                        let error = self.corrupt(sector, at, "fragment header cut short".into());
                        return Some(Err(error));
                    };
                    let (total, size) = (total as usize, usize::from(size));
                    let data_left = (usize::from(self.end - sector)) * SEGMENT_SIZE;
                    if size >= total || 7 + size > rest.len() || total > data_left {
                        let error = self.corrupt(
                            sector,
                            at,
                            format!("first fragment of {size} bytes of a {total}-byte record"),
                        );
                        return Some(Err(error));
                    }
                    let mut assembled = Vec::with_capacity(total);
                    assembled.extend_from_slice(&rest[7..7 + size]);
                    fragment = Some((position, total, assembled));
                    self.offset += 7 + size;
                }
                record::LRTYP_FRAGMENT => {
                    let Some((start, total, mut assembled)) = fragment.take() else {
                        let error = self.corrupt(
                            sector,
                            at,
                            "a record fragment without its beginning".into(),
                        );
                        return Some(Err(error));
                    };
                    let Some(size) = u16_at(rest, 1).map(usize::from) else {
                        let error = self.corrupt(sector, at, "fragment header cut short".into());
                        return Some(Err(error));
                    };
                    if size > total - assembled.len() || 3 + size > rest.len() {
                        let error = self.corrupt(
                            sector,
                            at,
                            format!("fragment of {size} bytes past its record or segment"),
                        );
                        return Some(Err(error));
                    }
                    assembled.extend_from_slice(&rest[3..3 + size]);
                    self.offset += 3 + size;
                    if assembled.len() == total {
                        self.after = self.position_after();
                        return Some(match record::size(&assembled) {
                            Ok(size) if size == total => Ok((start, Cow::Owned(assembled))),
                            Ok(size) => Err(self.corrupt(
                                start.sector,
                                usize::from(start.offset),
                                format!("assembled record of {total} bytes declares {size} bytes"),
                            )),
                            Err(reason) => {
                                Err(self.corrupt(start.sector, usize::from(start.offset), reason))
                            }
                        });
                    }
                    fragment = Some((start, total, assembled));
                }
                _ => {
                    if fragment.is_some() {
                        // ESE accepts an unfinished fragmented record only when
                        // a recovery's undo phase started at the next segment
                        // (a torn write from a crash during recovery).
                        let undo_start = at == SEGMENT_HEADER_SIZE
                            && [
                                RecordType::RecoveryUndo as u8,
                                RecordType::RecoveryUndo2 as u8,
                                RecordType::UndoInfo as u8,
                            ]
                            .contains(&kind);
                        if !undo_start {
                            let error = self.corrupt(
                                sector,
                                at,
                                "a record inside a fragmented record".into(),
                            );
                            return Some(Err(error));
                        }
                        // The unfinished record is dropped; ESE puts the
                        // record after it at the start of its segment.
                        self.after = LogPosition {
                            generation: self.file.header.generation,
                            sector,
                            offset: 0,
                        };
                    }
                    let position = self.after;
                    return Some(match record::size(rest) {
                        Ok(size) if size <= rest.len() => {
                            self.offset += size;
                            self.after = self.position_after();
                            Ok((position, Cow::Borrowed(&rest[..size])))
                        }
                        Ok(size) => Err(self.corrupt(
                            sector,
                            at,
                            format!(
                                "record of type {kind} and {size} bytes past the end of its segment"
                            ),
                        )),
                        Err(reason) => Err(self.corrupt(sector, at, reason)),
                    });
                }
            }
        }
    }
}

impl<'a> Iterator for Segments<'_, 'a> {
    type Item = RecordItem<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_record()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::checksum::NEW_CHECKSUM_FLAG;

    /// A log file of generation `generation`, 8 sectors, with `segments`
    /// (each a list of raw record bytes) in sectors 1 and up; the rest
    /// zero-filled.
    pub(crate) fn log_file(generation: u32, segments: &[Vec<u8>]) -> Vec<u8> {
        let sectors = 8u16;
        let mut file = vec![0u8; usize::from(sectors) * SEGMENT_SIZE];
        {
            let header = &mut file[..HEADER_SIZE];
            header[GENERATION..GENERATION + 4].copy_from_slice(&generation.to_le_bytes());
            header[SECTOR_SIZE..SECTOR_SIZE + 2].copy_from_slice(&4096u16.to_le_bytes());
            header[HEADER_SECTORS..HEADER_SECTORS + 2].copy_from_slice(&1u16.to_le_bytes());
            header[FILE_SECTORS..FILE_SECTORS + 2].copy_from_slice(&sectors.to_le_bytes());
            header[MAJOR..MAJOR + 4].copy_from_slice(&8u32.to_le_bytes());
            header[MINOR..MINOR + 4].copy_from_slice(&4000u32.to_le_bytes());
            header[UPDATE_MAJOR..UPDATE_MAJOR + 4].copy_from_slice(&130u32.to_le_bytes());
            header[SIGNATURE..SIGNATURE + 4].copy_from_slice(&0x1234u32.to_le_bytes());
            header[FILE_TYPE_OFFSET..FILE_TYPE_OFFSET + 4]
                .copy_from_slice(&FILE_TYPE_LOG.to_le_bytes());
            let sum = checksum::header(header);
            header[..4].copy_from_slice(&sum.to_le_bytes());
        }
        for (index, records) in segments.iter().enumerate() {
            let sector = index as u16 + 1;
            let start = usize::from(sector) * SEGMENT_SIZE;
            let segment = &mut file[start..start + SEGMENT_SIZE];
            segment[SEGMENT_POSITION + 2..SEGMENT_POSITION + 4]
                .copy_from_slice(&sector.to_le_bytes());
            segment[SEGMENT_POSITION + 4..SEGMENT_POSITION + 8]
                .copy_from_slice(&generation.to_le_bytes());
            segment[36..40].copy_from_slice(&NEW_CHECKSUM_FLAG.to_le_bytes());
            segment[SEGMENT_HEADER_SIZE..SEGMENT_HEADER_SIZE + records.len()]
                .copy_from_slice(records);
            seal(segment, sector);
        }
        file
    }

    /// Set a segment's checksums.
    pub(crate) fn seal(segment: &mut [u8], sector: u16) {
        let (xor, ecc) = checksum::xor_and_ecc(segment, 8, u32::from(sector));
        segment[..4].copy_from_slice(&xor.to_le_bytes());
        segment[4..8].copy_from_slice(&ecc.to_le_bytes());
    }

    /// A commit record (`LRCOMMIT0`) of session `procid` to level 0.
    pub(crate) fn commit0(procid: u16) -> Vec<u8> {
        let mut record = vec![RecordType::Commit0 as u8];
        record.extend(procid.to_le_bytes());
        record.push(0);
        record.extend(7u32.to_le_bytes());
        record
    }

    #[test]
    fn records_are_read_in_order_and_zeroed_segments_end_the_data() {
        let mut first = commit0(1);
        first.extend(commit0(2));
        let file = log_file(5, &[first, commit0(3)]);
        let log = LogFile::parse(&file).unwrap();
        assert_eq!(log.generation(), 5);
        assert_eq!(
            log.segments[..3],
            [
                SegmentState::Valid,
                SegmentState::Valid,
                SegmentState::Zeroed
            ]
        );
        let records: Vec<_> = log.records().map(Result::unwrap).collect();
        assert_eq!(records.len(), 3);
        assert_eq!(
            records[1].0,
            LogPosition {
                generation: 5,
                sector: 1,
                offset: 48
            }
        );
        // After the NOPs that fill sector 1, the next record keeps the
        // position where the last one ended, as ESE counts it.
        assert_eq!(records[0].0.offset, 0);
        assert_eq!(
            records[2].0,
            LogPosition {
                generation: 5,
                sector: 1,
                offset: 56
            }
        );
        assert_eq!(log.end().sector, 3);
    }

    #[test]
    fn a_fragmented_record_is_assembled() {
        // A commit split as 3 bytes then 5.
        let commit = commit0(9);
        let mut first = vec![record::LRTYP_FRAGMENT_BEGIN];
        first.extend(8u32.to_le_bytes());
        first.extend(3u16.to_le_bytes());
        first.extend(&commit[..3]);
        // Fill the rest of the segment with NOPs so the fragment continues
        // in the next segment.
        first.resize(SEGMENT_SIZE - SEGMENT_HEADER_SIZE, 0);
        let mut second = vec![record::LRTYP_FRAGMENT];
        second.extend(5u16.to_le_bytes());
        second.extend(&commit[3..]);
        let file = log_file(1, &[first, second]);
        let log = LogFile::parse(&file).unwrap();
        let records: Vec<_> = log.records().map(Result::unwrap).collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].1.as_ref(), commit.as_slice());
        assert_eq!(records[0].0.offset, 0);
    }

    #[test]
    fn a_shadow_copy_ends_the_data_and_patches_a_torn_segment() {
        let mut file = log_file(2, &[commit0(1)]);
        // Sector 2 holds a copy of sector 1 (its shadow): empty.
        let (head, tail) = file.split_at_mut(2 * SEGMENT_SIZE);
        tail[..SEGMENT_SIZE].copy_from_slice(&head[SEGMENT_SIZE..]);
        let log = LogFile::parse(&file).unwrap();
        assert_eq!(log.segments[1], SegmentState::Shadow);
        assert_eq!(log.records().count(), 1);
        // Tear sector 1: its shadow is read instead.
        file[SEGMENT_SIZE + 100] ^= 0xff;
        let log = LogFile::parse(&file).unwrap();
        assert_eq!(log.segments[0], SegmentState::FromShadow);
        assert_eq!(log.records().count(), 1);
    }

    #[test]
    fn damage_is_an_error() {
        // A torn segment without a shadow.
        let mut file = log_file(2, &[commit0(1), commit0(2)]);
        file[SEGMENT_SIZE + 100] ^= 0xff;
        assert!(matches!(
            LogFile::parse(&file),
            Err(LogError::Corrupt { .. })
        ));
        // A valid segment after a zeroed one.
        let mut file = log_file(2, &[commit0(1), vec![], commit0(2)]);
        file[2 * SEGMENT_SIZE..3 * SEGMENT_SIZE].fill(0);
        let err = LogFile::parse(&file).unwrap_err();
        assert!(err.to_string().contains("after the end"), "{err}");
        // A truncated file, a bad header checksum, a version 7 log.
        let file = log_file(2, &[commit0(1)]);
        assert!(matches!(
            LogFile::parse(&file[..file.len() - 1]),
            Err(LogError::TooShort { .. })
        ));
        let mut damaged = file.clone();
        damaged[100] ^= 1;
        assert!(matches!(
            LogFile::parse(&damaged),
            Err(LogError::HeaderChecksum { .. })
        ));
        let mut old = file;
        old[MAJOR..MAJOR + 4].copy_from_slice(&7u32.to_le_bytes());
        let sum = checksum::header(&old[..HEADER_SIZE]);
        old[..4].copy_from_slice(&sum.to_le_bytes());
        assert!(matches!(
            LogFile::parse(&old),
            Err(LogError::UnsupportedVersion(_))
        ));
    }

    #[test]
    fn unknown_record_types_stop_the_reading() {
        let file = log_file(1, &[vec![250, 1, 2, 3]]);
        let log = LogFile::parse(&file).unwrap();
        let mut records = log.records();
        assert!(records.next().unwrap().is_err());
        assert!(records.next().is_none());
    }
}
