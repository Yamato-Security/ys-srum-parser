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

//! A database page being changed: ESE's `CPAGE` line operations (insert,
//! replace, delete, flags, the external header, reorganisation) on a copy
//! of the page, with the same bookkeeping of the page header (`cbFree`,
//! `ibMicFree`, `itagState`), so that the lines of a page stay where later
//! log records expect them.
//!
//! Small pages (up to 8 KiB) keep each line's three flags in the top bits of
//! its tag's offset; large pages (16 and 32 KiB) in the top bits of the
//! line's first 16-bit word. Every access is checked: a page that doesn't
//! hold together is an error, never a panic.

use crate::bytes::{u16_at, u32_at, u64_at};

/// Page header field offsets (`PGHDR`, `PGHDR2`).
const DBTIME: usize = 8;
const PGNO_PREV: usize = 16;
const PGNO_NEXT: usize = 20;
const OBJID_FDP: usize = 24;
const CB_FREE: usize = 28;
const CB_UNCOMMITTED_FREE: usize = 30;
const IB_MIC_FREE: usize = 32;
const ITAG_STATE: usize = 34;
const FLAGS: usize = 36;
const PGNO_THIS: usize = 64;
const SMALL_HEADER: usize = 40;
const LARGE_HEADER: usize = 80;
const TAG_SIZE: usize = 4;
const SMALL_FIELD_MASK: u16 = 0x1fff;
const LARGE_FIELD_MASK: u16 = 0x7fff;
const TAG_FLAGS_SHIFT: u16 = 13;
const ITAG_MIC_FREE_MASK: u16 = 0x0fff;
const CTAG_RESERVED_SHIFT: u16 = 12;
const CTAG_RESERVED_MAX: u16 = 7;

/// Page flags (`CPAGE::fPage*`).
pub(crate) const PAGE_ROOT: u32 = 0x0001;
pub(crate) const PAGE_LEAF: u32 = 0x0002;
pub(crate) const PAGE_PARENT_OF_LEAF: u32 = 0x0004;
pub(crate) const PAGE_EMPTY: u32 = 0x0008;
pub(crate) const PAGE_SPACE_TREE: u32 = 0x0020;
pub(crate) const PAGE_NEW_RECORD_FORMAT: u32 = 0x0800;
pub(crate) const PAGE_NEW_CHECKSUM_FORMAT: u32 = 0x2000;
pub(crate) const PAGE_SCRUBBED: u32 = 0x4000;
pub(crate) const PAGE_PRE_INIT: u32 = 0x20000;

/// A page that doesn't hold together, or an operation it can't take.
pub(crate) type PageResult<T> = Result<T, String>;

/// A copy of a database page, changed in place.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PageBuf {
    pub(crate) number: u32,
    pub(crate) bytes: Vec<u8>,
    small: bool,
    /// Whether the database stores the count of reserved tags in
    /// `itagState` (format feature `JET_efvReservedTags`).
    reserved_tag_format: bool,
}

impl std::fmt::Debug for PageBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "page {} (dbtime {:#x}, flags {:#x}, {} lines)",
            self.number,
            self.dbtime(),
            self.flags(),
            self.clines().unwrap_or(0)
        )
    }
}

impl PageBuf {
    /// A copy of page `number` from `bytes`.
    pub(crate) fn new(number: u32, bytes: &[u8], reserved_tag_format: bool) -> Self {
        Self {
            number,
            small: bytes.len() <= 8192,
            bytes: bytes.to_vec(),
            reserved_tag_format,
        }
    }

    /// A new, empty page as ESE's `PreInitializeNewPage_` and
    /// `ConsumePreInitPage` make it.
    pub(crate) fn new_page(
        number: u32,
        page_size: usize,
        objid: u32,
        dbtime: u64,
        flags: u32,
        reserved_tag_format: bool,
    ) -> Self {
        let mut page = Self {
            number,
            small: page_size <= 8192,
            bytes: vec![0; page_size],
            reserved_tag_format,
        };
        page.set_u32(OBJID_FDP, objid);
        page.set_u64(DBTIME, dbtime);
        let data = page.data_size();
        page.set_u16(CB_FREE, (data - TAG_SIZE) as u16);
        if !page.small {
            page.set_u32(PGNO_THIS, number);
        }
        page.set_itag_state(1, 1);
        page.set_flags((flags | PAGE_NEW_RECORD_FORMAT) & !PAGE_PRE_INIT);
        page
    }

    fn u16(&self, at: usize) -> u16 {
        u16_at(&self.bytes, at).unwrap_or_default()
    }
    fn set_u16(&mut self, at: usize, value: u16) {
        self.bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn set_u32(&mut self, at: usize, value: u32) {
        self.bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn set_u64(&mut self, at: usize, value: u64) {
        self.bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn is_small(&self) -> bool {
        self.small
    }
    pub(crate) fn page_size(&self) -> usize {
        self.bytes.len()
    }
    fn header_size(&self) -> usize {
        if self.small {
            SMALL_HEADER
        } else {
            LARGE_HEADER
        }
    }
    /// Bytes for lines and tags.
    fn data_size(&self) -> usize {
        self.bytes.len() - self.header_size()
    }

    pub(crate) fn dbtime(&self) -> u64 {
        u64_at(&self.bytes, DBTIME).unwrap_or_default()
    }
    pub(crate) fn set_dbtime(&mut self, dbtime: u64) {
        self.set_u64(DBTIME, dbtime);
    }
    pub(crate) fn prev(&self) -> u32 {
        u32_at(&self.bytes, PGNO_PREV).unwrap_or_default()
    }
    pub(crate) fn set_prev(&mut self, pgno: u32) {
        self.set_u32(PGNO_PREV, pgno);
    }
    pub(crate) fn next(&self) -> u32 {
        u32_at(&self.bytes, PGNO_NEXT).unwrap_or_default()
    }
    pub(crate) fn set_next(&mut self, pgno: u32) {
        self.set_u32(PGNO_NEXT, pgno);
    }
    pub(crate) fn objid(&self) -> u32 {
        u32_at(&self.bytes, OBJID_FDP).unwrap_or_default()
    }
    pub(crate) fn flags(&self) -> u32 {
        u32_at(&self.bytes, FLAGS).unwrap_or_default()
    }
    pub(crate) fn set_flags(&mut self, flags: u32) {
        self.set_u32(FLAGS, flags);
    }
    pub(crate) fn is_leaf(&self) -> bool {
        self.flags() & PAGE_LEAF != 0
    }
    pub(crate) fn is_root(&self) -> bool {
        self.flags() & PAGE_ROOT != 0
    }
    pub(crate) fn cb_free(&self) -> usize {
        usize::from(self.u16(CB_FREE))
    }
    pub(crate) fn cb_uncommitted_free(&self) -> usize {
        usize::from(self.u16(CB_UNCOMMITTED_FREE))
    }
    pub(crate) fn set_cb_uncommitted_free(&mut self, cb: usize) {
        self.set_u16(CB_UNCOMMITTED_FREE, cb as u16);
    }
    fn ib_mic_free(&self) -> usize {
        usize::from(self.u16(IB_MIC_FREE))
    }
    fn itag_mic_free(&self) -> usize {
        usize::from(self.u16(ITAG_STATE) & ITAG_MIC_FREE_MASK)
    }
    fn ctag_reserved(&self) -> usize {
        usize::from((self.u16(ITAG_STATE) >> CTAG_RESERVED_SHIFT) & CTAG_RESERVED_MAX).max(1)
    }

    /// `SetITagState_`: the count of reserved tags is stored when the
    /// database's format has them or the page already stores one.
    fn set_itag_state(&mut self, itag_mic_free: usize, ctag_reserved: usize) {
        let stored = self.u16(ITAG_STATE) >> CTAG_RESERVED_SHIFT;
        let value = if self.reserved_tag_format || stored > 0 {
            ((ctag_reserved as u16) << CTAG_RESERVED_SHIFT) | itag_mic_free as u16
        } else {
            itag_mic_free as u16
        };
        self.set_u16(ITAG_STATE, value);
    }

    fn set_itag_mic_free(&mut self, itag_mic_free: usize) {
        let ctag = self.ctag_reserved();
        self.set_itag_state(itag_mic_free, ctag);
    }

    /// Lines, the tags after the reserved ones.
    pub(crate) fn clines(&self) -> PageResult<usize> {
        let itags = self.itag_mic_free();
        if itags * TAG_SIZE > self.data_size() {
            return Err(format!("page {}: {itags} tags do not fit", self.number));
        }
        itags.checked_sub(self.ctag_reserved()).ok_or_else(|| {
            format!(
                "page {}: {itags} tags, fewer than its {} reserved",
                self.number,
                self.ctag_reserved()
            )
        })
    }

    fn tag_at(&self, itag: usize) -> PageResult<usize> {
        if itag >= self.itag_mic_free() || (itag + 1) * TAG_SIZE > self.data_size() {
            return Err(format!("page {}: tag {itag} out of range", self.number));
        }
        Ok(self.bytes.len() - TAG_SIZE * (itag + 1))
    }

    fn mask(&self) -> u16 {
        if self.small {
            SMALL_FIELD_MASK
        } else {
            LARGE_FIELD_MASK
        }
    }

    fn tag_cb(&self, itag: usize) -> PageResult<usize> {
        let at = self.tag_at(itag)?;
        Ok(usize::from(self.u16(at) & self.mask()))
    }

    fn tag_ib(&self, itag: usize) -> PageResult<usize> {
        let at = self.tag_at(itag)?;
        Ok(usize::from(self.u16(at + 2) & self.mask()))
    }

    fn set_tag_cb(&mut self, itag: usize, cb: usize) -> PageResult<()> {
        let at = self.tag_at(itag)?;
        let mask = self.mask();
        let raw = (self.u16(at) & !mask) | (cb as u16 & mask);
        self.set_u16(at, raw);
        Ok(())
    }

    fn set_tag_ib(&mut self, itag: usize, ib: usize) -> PageResult<()> {
        let at = self.tag_at(itag)?;
        let mask = self.mask();
        let raw = (self.u16(at + 2) & !mask) | (ib as u16 & mask);
        self.set_u16(at + 2, raw);
        Ok(())
    }

    /// The flags of tag `itag` (`TAG::FFlags`).
    fn tag_flags(&self, itag: usize) -> PageResult<u8> {
        if self.small {
            let at = self.tag_at(itag)?;
            Ok((self.u16(at + 2) >> TAG_FLAGS_SHIFT) as u8)
        } else {
            let cb = self.tag_cb(itag)?;
            if cb < 2 {
                return Ok(0);
            }
            let start = self.header_size() + self.tag_ib(itag)?;
            let word = u16_at(&self.bytes, start)
                .ok_or_else(|| format!("page {}: tag {itag} off the page", self.number))?;
            Ok((word >> TAG_FLAGS_SHIFT) as u8)
        }
    }

    /// `TAG::SetFlags`.
    fn set_tag_flags(&mut self, itag: usize, flags: u8) -> PageResult<()> {
        let flags = u16::from(flags & 0x7);
        if self.small {
            let at = self.tag_at(itag)?;
            let raw = (self.u16(at + 2) & SMALL_FIELD_MASK) | (flags << TAG_FLAGS_SHIFT);
            self.set_u16(at + 2, raw);
            return Ok(());
        }
        let cb = self.tag_cb(itag)?;
        if itag == 0 || cb < 2 {
            if flags != 0 {
                return Err(format!(
                    "page {}: flags for tag {itag} of {cb} bytes",
                    self.number
                ));
            }
            return Ok(());
        }
        let start = self.header_size() + self.tag_ib(itag)?;
        let word = u16_at(&self.bytes, start)
            .ok_or_else(|| format!("page {}: tag {itag} off the page", self.number))?;
        self.set_u16(
            start,
            (word & SMALL_FIELD_MASK) | (flags << TAG_FLAGS_SHIFT),
        );
        Ok(())
    }

    /// The bytes of tag `itag`, checked to lie between the header and the
    /// tag array.
    fn tag_bytes(&self, itag: usize) -> PageResult<&[u8]> {
        let cb = self.tag_cb(itag)?;
        if cb == 0 {
            return Ok(&[]);
        }
        let start = self.header_size() + self.tag_ib(itag)?;
        let end = start + cb;
        let tags_start = self.bytes.len() - TAG_SIZE * self.itag_mic_free();
        if end > tags_start {
            return Err(format!(
                "page {}: tag {itag} locates bytes outside the page's data",
                self.number
            ));
        }
        Ok(&self.bytes[start..end])
    }

    /// Line `iline` and its flags.
    pub(crate) fn line(&self, iline: usize) -> PageResult<(&[u8], u8)> {
        if iline >= self.clines()? {
            return Err(format!(
                "page {}: line {iline} of {}",
                self.number,
                self.clines()?
            ));
        }
        let itag = iline + self.ctag_reserved();
        let bytes = self.tag_bytes(itag)?;
        Ok((bytes, self.tag_flags(itag)?))
    }

    /// The external header (tag 0).
    pub(crate) fn external_header(&self) -> PageResult<&[u8]> {
        if self.itag_mic_free() == 0 {
            return Err(format!("page {}: no external header", self.number));
        }
        self.tag_bytes(0)
    }

    /// Bytes free after the last line (`CbContiguousFree_`).
    fn contiguous_free(&self) -> isize {
        self.data_size() as isize
            - self.ib_mic_free() as isize
            - (TAG_SIZE * self.itag_mic_free()) as isize
    }

    /// `FreeSpace_`: make `cb` contiguous bytes, reorganising if needed.
    fn free_space(&mut self, cb: usize) -> PageResult<()> {
        if cb > self.cb_free() {
            return Err(format!(
                "page {}: {cb} bytes needed, {} free",
                self.number,
                self.cb_free()
            ));
        }
        if self.contiguous_free() < cb as isize {
            self.reorganize()?;
        }
        if self.contiguous_free() < cb as isize {
            return Err(format!(
                "page {}: {cb} bytes needed, {} contiguous after reorganising (free count {})",
                self.number,
                self.contiguous_free(),
                self.cb_free()
            ));
        }
        Ok(())
    }

    /// `ReorganizeData_`: move every line down, in order of offset, so the
    /// free space is contiguous.
    pub(crate) fn reorganize(&mut self) -> PageResult<()> {
        let count = self.itag_mic_free();
        let mut tags = Vec::with_capacity(count);
        for itag in 0..count {
            tags.push((self.tag_ib(itag)?, itag));
        }
        tags.sort_by_key(|&(ib, itag)| (ib, itag));
        let header = self.header_size();
        let mut dest = 0usize;
        for (ib, itag) in tags {
            let cb = self.tag_cb(itag)?;
            if cb != 0 {
                if ib < dest {
                    return Err(format!(
                        "page {}: tags overlap while reorganising",
                        self.number
                    ));
                }
                let source = header + ib;
                if source + cb > self.bytes.len() {
                    return Err(format!("page {}: tag {itag} off the page", self.number));
                }
                self.bytes.copy_within(source..source + cb, header + dest);
            }
            self.set_tag_ib(itag, dest)?;
            dest += cb;
        }
        self.set_u16(IB_MIC_FREE, dest as u16);
        Ok(())
    }

    /// Copy `parts` to tag `itag`'s place and set its flags (`CopyData_`).
    fn copy_parts(&mut self, itag: usize, parts: &[&[u8]], flags: u8) -> PageResult<()> {
        let start = self.header_size() + self.tag_ib(itag)?;
        let total: usize = parts.iter().map(|part| part.len()).sum();
        if start + total > self.bytes.len() {
            return Err(format!("page {}: line off the page", self.number));
        }
        let mut at = start;
        for part in parts {
            self.bytes[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        if itag != 0 {
            self.set_tag_flags(itag, flags)?;
        }
        Ok(())
    }

    /// `CPAGE::Insert`: insert a line at `iline`, moving the later lines up.
    pub(crate) fn insert(&mut self, iline: usize, parts: &[&[u8]], flags: u8) -> PageResult<()> {
        let clines = self.clines()?;
        if iline > clines {
            return Err(format!(
                "page {}: insert at line {iline} of {clines}",
                self.number
            ));
        }
        let itag = iline + self.ctag_reserved();
        let total: usize = parts.iter().map(|part| part.len()).sum();
        self.free_space(total + TAG_SIZE)?;
        // ExpandTagArray_: tags grow down from the end of the page.
        let count = self.itag_mic_free();
        let end = self.bytes.len();
        let low = end - TAG_SIZE * (count + 1);
        let high = end - TAG_SIZE * itag;
        self.bytes.copy_within(low + TAG_SIZE..high, low);
        self.set_itag_mic_free(count + 1);
        let at = self.tag_at(itag)?;
        self.bytes[at..at + TAG_SIZE].fill(0);
        let ib = self.ib_mic_free();
        self.set_tag_ib(itag, ib)?;
        self.set_u16(IB_MIC_FREE, (ib + total) as u16);
        self.set_tag_cb(itag, total)?;
        let free = self.cb_free() - total - TAG_SIZE;
        self.set_u16(CB_FREE, free as u16);
        self.copy_parts(itag, parts, flags)
    }

    /// `CPAGE::Replace` of tag `itag`.
    fn replace_tag(&mut self, itag: usize, parts: &[&[u8]], flags: u8) -> PageResult<()> {
        let total: usize = parts.iter().map(|part| part.len()).sum();
        let cb = self.tag_cb(itag)?;
        let ib = self.tag_ib(itag)?;
        let diff = cb as isize - total as isize;
        if diff < 0 && (-diff) as usize > self.cb_free() {
            return Err(format!(
                "page {}: line grows by {} bytes, {} free",
                self.number,
                -diff,
                self.cb_free()
            ));
        }
        let last = ib + cb == self.ib_mic_free();
        if diff >= 0 || (last && self.contiguous_free() >= -diff) {
            if last {
                let mic = (self.ib_mic_free() as isize - diff) as usize;
                self.set_u16(IB_MIC_FREE, mic as u16);
            }
            let free = (self.cb_free() as isize + diff) as usize;
            self.set_u16(CB_FREE, free as u16);
        } else {
            // Growing: the line moves. Its old bytes may be what we copy
            // (a node's own key), so keep them first.
            let owned: Vec<Vec<u8>> = parts.iter().map(|part| part.to_vec()).collect();
            let free = self.cb_free() + cb;
            self.set_u16(CB_FREE, free as u16);
            self.set_tag_ib(itag, 0)?;
            self.set_tag_cb(itag, 0)?;
            if self.small {
                self.set_tag_flags(itag, 0)?;
            }
            self.free_space(total)?;
            let ib = self.ib_mic_free();
            self.set_tag_ib(itag, ib)?;
            self.set_u16(IB_MIC_FREE, (ib + total) as u16);
            let free = self.cb_free() - total;
            self.set_u16(CB_FREE, free as u16);
            self.set_tag_cb(itag, total)?;
            let parts: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
            return self.copy_parts(itag, &parts, flags);
        }
        self.set_tag_cb(itag, total)?;
        self.copy_parts(itag, parts, flags)
    }

    /// `CPAGE::Replace`: replace line `iline`.
    pub(crate) fn replace(&mut self, iline: usize, parts: &[&[u8]], flags: u8) -> PageResult<()> {
        let clines = self.clines()?;
        if iline >= clines {
            return Err(format!(
                "page {}: replace line {iline} of {clines}",
                self.number
            ));
        }
        // The parts may point into this page: copy them out first.
        let owned: Vec<Vec<u8>> = parts.iter().map(|part| part.to_vec()).collect();
        let parts: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let itag = iline + self.ctag_reserved();
        self.replace_tag(itag, &parts, flags)
    }

    /// `CPAGE::SetExternalHeader`: replace tag 0.
    pub(crate) fn set_external_header(&mut self, parts: &[&[u8]]) -> PageResult<()> {
        let owned: Vec<Vec<u8>> = parts.iter().map(|part| part.to_vec()).collect();
        let parts: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        self.replace_tag(0, &parts, 0)
    }

    /// `CPAGE::ReplaceFlags`.
    pub(crate) fn replace_flags(&mut self, iline: usize, flags: u8) -> PageResult<()> {
        let clines = self.clines()?;
        if iline >= clines {
            return Err(format!(
                "page {}: flags of line {iline} of {clines}",
                self.number
            ));
        }
        let itag = iline + self.ctag_reserved();
        self.set_tag_flags(itag, flags)
    }

    /// `CPAGE::Delete`: remove line `iline`, moving the later lines down.
    pub(crate) fn delete(&mut self, iline: usize) -> PageResult<()> {
        let clines = self.clines()?;
        if iline >= clines {
            return Err(format!(
                "page {}: delete line {iline} of {clines}",
                self.number
            ));
        }
        let itag = iline + self.ctag_reserved();
        let cb = self.tag_cb(itag)?;
        let ib = self.tag_ib(itag)?;
        if cb + ib == self.ib_mic_free() {
            self.set_u16(IB_MIC_FREE, ib as u16);
        }
        let free = self.cb_free() + cb + TAG_SIZE;
        self.set_u16(CB_FREE, free as u16);
        let count = self.itag_mic_free();
        let end = self.bytes.len();
        // Tags itag+1..count move to itag..count-1.
        let low = end - TAG_SIZE * count;
        let high = end - TAG_SIZE * (itag + 1);
        self.bytes.copy_within(low..high, low + TAG_SIZE);
        self.set_itag_mic_free(count - 1);
        if self.cb_free() + TAG_SIZE + self.header_size() == self.bytes.len() {
            self.set_u16(IB_MIC_FREE, 0);
        }
        Ok(())
    }

    /// Recompute the checksums, in the format the page has.
    pub(crate) fn seal(&mut self) {
        crate::checksum::seal_page(&mut self.bytes, self.number, !self.small);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(size: usize) -> PageBuf {
        PageBuf::new_page(7, size, 42, 100, PAGE_LEAF, false)
    }

    fn lines(page: &PageBuf) -> Vec<(Vec<u8>, u8)> {
        (0..page.clines().unwrap())
            .map(|iline| {
                let (bytes, flags) = page.line(iline).unwrap();
                (bytes.to_vec(), flags)
            })
            .collect()
    }

    #[test]
    fn lines_insert_replace_and_delete_in_order() {
        for size in [4096, 32768] {
            let mut p = page(size);
            let free = p.cb_free();
            p.insert(0, &[&[2, 0], b"bb", &[1]], 0).unwrap();
            p.insert(0, &[&[2, 0], b"aa", &[2]], 2).unwrap();
            p.insert(2, &[&[2, 0], b"cc", &[3]], 0).unwrap();
            assert_eq!(p.clines().unwrap(), 3);
            assert_eq!(p.cb_free(), free - 3 * (5 + TAG_SIZE));
            let got = lines(&p);
            assert_eq!(got[0].1, 2, "flags kept on {size}");
            if size > 8192 {
                // Large pages keep the flags in the line's first word.
                assert_eq!(got[0].0, [2, 0x40, b'a', b'a', 2]);
            } else {
                assert_eq!(got[0].0, [2, 0, b'a', b'a', 2]);
            }
            assert_eq!(got[1].0, [2, 0, b'b', b'b', 1]);
            assert_eq!(got[2].0, [2, 0, b'c', b'c', 3]);
            // Grow the first line: it moves; shrink the last: it stays.
            p.replace(0, &[&[2, 0], b"aa", &[9, 9, 9]], 2).unwrap();
            p.replace(2, &[&[2, 0], b"c"], 0).unwrap();
            assert_eq!(p.line(0).unwrap().0.len(), 7);
            assert_eq!(p.line(2).unwrap().0, [2, 0, b'c']);
            p.delete(1).unwrap();
            assert_eq!(p.clines().unwrap(), 2);
            assert_eq!(p.line(1).unwrap().0, [2, 0, b'c']);
            p.delete(0).unwrap();
            p.delete(0).unwrap();
            assert_eq!(p.cb_free(), free);
            assert_eq!(p.ib_mic_free(), 0);
        }
    }

    #[test]
    fn a_full_page_is_reorganised_and_overflow_is_an_error() {
        let mut p = page(4096);
        let big = vec![7u8; 1000];
        for iline in 0..3 {
            p.insert(iline, &[&big], 0).unwrap();
        }
        // Delete the middle line: 1000 bytes free but not contiguous.
        p.delete(1).unwrap();
        let more = vec![8u8; 1500];
        p.insert(1, &[&more], 0).unwrap();
        assert_eq!(p.line(1).unwrap().0, more.as_slice());
        assert_eq!(p.line(0).unwrap().0, big.as_slice());
        assert_eq!(p.line(2).unwrap().0, big.as_slice());
        assert!(p.insert(0, &[&vec![0u8; 4000]], 0).is_err());
        assert!(p.delete(9).is_err());
        assert!(p.insert(9, &[b"x"], 0).is_err());
    }

    #[test]
    fn external_headers_are_replaced() {
        let mut p = page(8192);
        p.insert(0, &[b"line"], 0).unwrap();
        p.set_external_header(&[b"prefix"]).unwrap();
        assert_eq!(p.external_header().unwrap(), b"prefix");
        assert_eq!(p.line(0).unwrap().0, b"line");
    }
}
