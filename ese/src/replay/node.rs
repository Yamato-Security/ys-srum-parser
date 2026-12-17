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

//! Nodes (ESE's `node.cxx`): a line is an optional count of key bytes
//! shared with the page's prefix (when flagged compressed), the count of
//! the key's own bytes, those bytes, then the data. The page's prefix is
//! its external header on pages that aren't roots.
//!
//! Keys are handled whole here (the shared part and the node's own bytes
//! together), so comparing them is comparing byte strings, as ESE's
//! `CmpKey` does with its two-part keys.

use std::cmp::Ordering;

use super::page::{PageBuf, PageResult};
use crate::bytes::u16_at;

/// Node flags (`fND*`).
pub(crate) const VERSION: u8 = 0x01;
pub(crate) const DELETED: u8 = 0x02;
pub(crate) const COMPRESSED: u8 = 0x04;
/// Bytes of a key count, and the most bytes a shared prefix count makes
/// worth sharing (`cbPrefixOverhead`).
const KEY_COUNT: usize = 2;
pub(crate) const PREFIX_OVERHEAD: usize = 2;
const KEY_COUNT_MASK: u16 = 0x1fff;

/// A node: its whole key, its data, its flags, and how many of its key's
/// bytes it shares with the page's prefix.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Kdf {
    pub(crate) key: Vec<u8>,
    pub(crate) data: Vec<u8>,
    pub(crate) flags: u8,
    /// Key bytes taken from the page's prefix (`key.prefix.Cb()`).
    pub(crate) prefix_size: usize,
}

impl Kdf {
    pub(crate) fn is_deleted(&self) -> bool {
        self.flags & DELETED != 0
    }

    /// Its bookmark: the key, and the data too in a tree of non-unique keys.
    pub(crate) fn bookmark(&self, unique: bool) -> Bookmark {
        Bookmark {
            key: self.key.clone(),
            data: if unique {
                Vec::new()
            } else {
                self.data.clone()
            },
        }
    }
}

/// A node's identity in its tree (`BOOKMARK`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Hash)]
pub(crate) struct Bookmark {
    pub(crate) key: Vec<u8>,
    pub(crate) data: Vec<u8>,
}

/// `CmpKeyData`: by key, then by data.
pub(crate) fn compare_key_data(key1: &[u8], data1: &[u8], key2: &[u8], data2: &[u8]) -> Ordering {
    key1.cmp(key2).then_with(|| data1.cmp(data2))
}

/// `CmpKeyWithKeyData`: a key against a key followed by data.
fn compare_key_with_key_data(key: &[u8], bm_key: &[u8], bm_data: &[u8]) -> Ordering {
    let joined_len = bm_key.len() + bm_data.len();
    let common = key.len().min(joined_len);
    for index in 0..common {
        let other = if index < bm_key.len() {
            bm_key[index]
        } else {
            bm_data[index - bm_key.len()]
        };
        match key[index].cmp(&other) {
            Ordering::Equal => {}
            unequal => return unequal,
        }
    }
    key.len().cmp(&joined_len)
}

/// The number of leading bytes two keys share (`CbCommonKey`).
pub(crate) fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

/// The page's key prefix: the external header, except on root pages.
pub(crate) fn page_prefix(page: &PageBuf) -> PageResult<Vec<u8>> {
    if page.is_root() {
        return Ok(Vec::new());
    }
    Ok(page.external_header()?.to_vec())
}

/// Node `iline` of `page` (`NDIGetKeydataflags`).
pub(crate) fn get(page: &PageBuf, iline: usize) -> PageResult<Kdf> {
    let (stored, flags) = page.line(iline)?;
    decode(page, stored, flags, iline)
}

fn decode(page: &PageBuf, stored: &[u8], flags: u8, iline: usize) -> PageResult<Kdf> {
    let bad = || format!("page {}: node {iline} cut short", page.number);
    let (prefix_size, at) = if flags & COMPRESSED != 0 {
        (
            usize::from(u16_at(stored, 0).ok_or_else(bad)? & KEY_COUNT_MASK),
            PREFIX_OVERHEAD,
        )
    } else {
        (0, 0)
    };
    let suffix_size = usize::from(u16_at(stored, at).ok_or_else(bad)? & KEY_COUNT_MASK);
    let suffix_start = at + KEY_COUNT;
    let suffix = stored
        .get(suffix_start..suffix_start + suffix_size)
        .ok_or_else(bad)?;
    let data = &stored[suffix_start + suffix_size..];
    let mut key = Vec::with_capacity(prefix_size + suffix_size);
    if prefix_size > 0 {
        let prefix = page_prefix(page)?;
        let shared = prefix.get(..prefix_size).ok_or_else(|| {
            format!(
                "page {}: node {iline} shares {prefix_size} key bytes, the prefix has {}",
                page.number,
                prefix.len()
            )
        })?;
        key.extend_from_slice(shared);
    }
    key.extend_from_slice(suffix);
    Ok(Kdf {
        key,
        data: data.to_vec(),
        flags,
        prefix_size,
    })
}

/// The bytes of node `kdf` stored sharing `prefix_size` key bytes with the
/// page's prefix, and its line flags (`CdataNDIPrefixAndKeydataflagsToDataflags`).
fn encode(kdf: &Kdf, prefix_size: usize) -> PageResult<(Vec<u8>, u8)> {
    if prefix_size > kdf.key.len() {
        return Err(format!(
            "a node of {} key bytes sharing {prefix_size}",
            kdf.key.len()
        ));
    }
    let suffix = &kdf.key[prefix_size..];
    let mut line = Vec::with_capacity(4 + suffix.len() + kdf.data.len());
    let mut flags = kdf.flags;
    if prefix_size > 0 {
        line.extend_from_slice(&(prefix_size as u16).to_le_bytes());
        flags |= COMPRESSED;
    } else {
        flags &= !COMPRESSED;
    }
    line.extend_from_slice(&(suffix.len() as u16).to_le_bytes());
    line.extend_from_slice(suffix);
    line.extend_from_slice(&kdf.data);
    Ok((line, flags))
}

/// `NDInsert` with a prefix count: insert `kdf` at `iline`, sharing
/// `prefix_size` bytes of its key with the page's prefix.
pub(crate) fn insert(
    page: &mut PageBuf,
    iline: usize,
    kdf: &Kdf,
    prefix_size: usize,
) -> PageResult<()> {
    let (stored, flags) = encode(kdf, prefix_size)?;
    page.insert(iline, &[&stored], flags)
}

/// Replace node `iline`'s data, keeping its key, its prefix count and
/// adding `extra_flags` (`NDReplace`, `ErrNDReplace`).
pub(crate) fn replace_data(
    page: &mut PageBuf,
    iline: usize,
    data: &[u8],
    extra_flags: u8,
) -> PageResult<()> {
    let mut kdf = get(page, iline)?;
    kdf.data = data.to_vec();
    kdf.flags |= extra_flags;
    let prefix = kdf.prefix_size;
    let (stored, flags) = encode(&kdf, prefix)?;
    page.replace(iline, &[&stored], flags)
}

/// Replace node `iline` with `kdf` keeping its prefix count
/// (`ErrNDFlagInsertAndReplaceData`).
pub(crate) fn replace_node(page: &mut PageBuf, iline: usize, kdf: &Kdf) -> PageResult<()> {
    let current = get(page, iline)?;
    let (stored, flags) = encode(kdf, current.prefix_size)?;
    page.replace(iline, &[&stored], flags)
}

/// Re-store node `iline` sharing `prefix_size` bytes of its key with the
/// page's prefix as it is now; the old prefix is `old_prefix` when the
/// node's shared bytes are no longer on the page (`NDGrowCbPrefix`,
/// `NDShrinkCbPrefix`).
pub(crate) fn set_prefix_size(
    page: &mut PageBuf,
    iline: usize,
    prefix_size: usize,
    old_prefix: Option<&[u8]>,
) -> PageResult<()> {
    let (stored, flags) = page.line(iline)?;
    let stored = stored.to_vec();
    let mut kdf = match old_prefix {
        None => decode(page, &stored, flags, iline)?,
        Some(old) => {
            // Decode against the old prefix, which the page no longer has.
            let bad = || format!("page {}: node {iline} cut short", page.number);
            let (shared, at) = if flags & COMPRESSED != 0 {
                (
                    usize::from(u16_at(&stored, 0).ok_or_else(bad)? & KEY_COUNT_MASK),
                    PREFIX_OVERHEAD,
                )
            } else {
                (0, 0)
            };
            let suffix_size = usize::from(u16_at(&stored, at).ok_or_else(bad)? & KEY_COUNT_MASK);
            let start = at + KEY_COUNT;
            let suffix = stored.get(start..start + suffix_size).ok_or_else(bad)?;
            let mut key = old.get(..shared).ok_or_else(bad)?.to_vec();
            key.extend_from_slice(suffix);
            Kdf {
                key,
                data: stored[start + suffix_size..].to_vec(),
                flags,
                prefix_size: shared,
            }
        }
    };
    kdf.flags = flags;
    let (bytes, flags) = encode(&kdf, prefix_size)?;
    page.replace(iline, &[&bytes], flags)
}

/// Set node `iline`'s flag(s) (`NDISetFlag`).
pub(crate) fn set_flag(page: &mut PageBuf, iline: usize, flag: u8) -> PageResult<()> {
    let (_, flags) = page.line(iline)?;
    page.replace_flags(iline, flags | flag)
}

/// Clear node `iline`'s flag(s) (`NDIResetFlag`).
pub(crate) fn reset_flag(page: &mut PageBuf, iline: usize, flag: u8) -> PageResult<()> {
    let (_, flags) = page.line(iline)?;
    page.replace_flags(iline, flags & !flag)
}

/// `NDSetPrefix`: set the page's prefix (non-root pages).
pub(crate) fn set_page_prefix(page: &mut PageBuf, prefix: &[u8]) -> PageResult<()> {
    if page.is_root() {
        if prefix.is_empty() {
            return Ok(());
        }
        return Err(format!("page {}: a prefix on a root page", page.number));
    }
    page.set_external_header(&[prefix])
}

/// `NDBulkDelete`: delete the lines from `iline` to the end, last first.
pub(crate) fn bulk_delete(page: &mut PageBuf, iline: usize, count: usize) -> PageResult<()> {
    if iline + count != page.clines()? {
        return Err(format!(
            "page {}: bulk delete of {count} lines from {iline} of {}",
            page.number,
            page.clines()?
        ));
    }
    for line in (iline..iline + count).rev() {
        page.delete(line)?;
    }
    Ok(())
}

/// Whether node `iline`'s key and data compare to the bookmark (`IlineNDISeekGEQ`):
/// the first line greater than or equal to it, and the last comparison.
pub(crate) fn seek_geq(
    page: &PageBuf,
    bm: &Bookmark,
    unique: bool,
) -> PageResult<(Option<usize>, Ordering)> {
    let clines = page.clines()?;
    let mut first = 0usize;
    let mut last = clines as isize - 1;
    let mut found = None;
    let mut compare = Ordering::Equal;
    let mut node_key = Vec::new();
    while first as isize <= last {
        let mid = usize::midpoint(first, last as usize);
        let kdf = get(page, mid)?;
        let data: &[u8] = if unique { &[] } else { &kdf.data };
        compare = compare_key_data(&kdf.key, data, &bm.key, &bm.data);
        node_key = kdf.key;
        match compare {
            Ordering::Less => first = mid + 1,
            Ordering::Equal => {
                found = Some(mid);
                break;
            }
            Ordering::Greater => {
                last = mid as isize;
                if last as usize == first {
                    found = Some(mid);
                    break;
                }
            }
        }
    }
    let last_compare = if compare != Ordering::Equal && bm.data.is_empty() {
        node_key.as_slice().cmp(bm.key.as_slice())
    } else {
        compare
    };
    Ok((found, last_compare))
}

/// `IlineNDISeekGEQInternal`: the line of an internal page to descend to for
/// `bm`, and whether its key equals the bookmark.
pub(crate) fn seek_internal(page: &PageBuf, bm: &Bookmark) -> PageResult<(usize, bool)> {
    let clines = page.clines()?;
    if clines == 0 {
        return Err(format!("page {}: seek on an empty page", page.number));
    }
    let mut first = 0usize;
    let mut last = clines - 1;
    let mut mid = 0usize;
    let mut compare = Ordering::Equal;
    while first <= last {
        mid = usize::midpoint(first, last);
        let kdf = get(page, mid)?;
        compare = compare_key_with_key_data(&kdf.key, &bm.key, &bm.data);
        match compare {
            Ordering::Less => first = mid + 1,
            Ordering::Equal => break,
            Ordering::Greater => {
                last = mid;
                if last == first {
                    break;
                }
            }
        }
    }
    Ok((mid, compare == Ordering::Equal && !bm.key.is_empty()))
}

/// `ErrNDSeek` on an internal page: the line whose child holds `bm`.
pub(crate) fn seek_internal_page(page: &PageBuf, bm: &Bookmark) -> PageResult<usize> {
    let (iline, equal) = seek_internal(page, bm)?;
    if equal {
        if iline + 1 >= page.clines()? {
            return Err(format!(
                "page {}: seek matched the last separator",
                page.number
            ));
        }
        Ok(iline + 1)
    } else {
        Ok(iline)
    }
}

/// The child page a branch node points to.
pub(crate) fn child(kdf: &Kdf, pgno: u32) -> PageResult<u32> {
    match kdf.data.as_slice() {
        [a, b, c, d] => Ok(u32::from_le_bytes([*a, *b, *c, *d])),
        other => Err(format!(
            "page {pgno}: branch node with {} data bytes",
            other.len()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::page::{PAGE_LEAF, PageBuf};

    fn page() -> PageBuf {
        PageBuf::new_page(3, 4096, 9, 1, PAGE_LEAF, false)
    }

    fn kdf(key: &[u8], data: &[u8]) -> Kdf {
        Kdf {
            key: key.to_vec(),
            data: data.to_vec(),
            ..Kdf::default()
        }
    }

    #[test]
    fn nodes_share_the_page_prefix() {
        let mut p = page();
        set_page_prefix(&mut p, b"abcdef").unwrap();
        insert(&mut p, 0, &kdf(b"abcdex", b"1"), 5).unwrap();
        insert(&mut p, 1, &kdf(b"zz", b"2"), 0).unwrap();
        let first = get(&p, 0).unwrap();
        assert_eq!(first.key, b"abcdex");
        assert_eq!(first.prefix_size, 5);
        assert_eq!(first.flags & COMPRESSED, COMPRESSED);
        assert_eq!(p.line(0).unwrap().0, [5, 0, 1, 0, b'x', b'1']);
        // Shrink the shared part, keeping the key.
        set_prefix_size(&mut p, 0, 3, None).unwrap();
        assert_eq!(get(&p, 0).unwrap().key, b"abcdex");
        // Change the page's prefix, re-storing the node against the old one.
        set_page_prefix(&mut p, b"ab").unwrap();
        set_prefix_size(&mut p, 0, 2, Some(b"abcdef")).unwrap();
        assert_eq!(get(&p, 0).unwrap().key, b"abcdex");
        replace_data(&mut p, 1, b"longer data", VERSION).unwrap();
        let second = get(&p, 1).unwrap();
        assert_eq!(second.data, b"longer data");
        assert_eq!(second.flags, VERSION);
    }

    #[test]
    fn seeks_find_the_first_greater_or_equal() {
        let mut p = page();
        for (iline, key) in [b"b", b"d", b"f"].iter().enumerate() {
            insert(&mut p, iline, &kdf(*key, b"x"), 0).unwrap();
        }
        let bm = |key: &[u8]| Bookmark {
            key: key.to_vec(),
            data: Vec::new(),
        };
        assert_eq!(seek_geq(&p, &bm(b"d"), true).unwrap().0, Some(1));
        assert_eq!(seek_geq(&p, &bm(b"c"), true).unwrap().0, Some(1));
        assert_eq!(seek_geq(&p, &bm(b"a"), true).unwrap().0, Some(0));
        assert_eq!(seek_geq(&p, &bm(b"g"), true).unwrap().0, None);
        assert_eq!(
            compare_key_with_key_data(b"ab", b"a", b"b"),
            Ordering::Equal
        );
        assert_eq!(compare_key_with_key_data(b"ab", b"a", b"c"), Ordering::Less);
        assert_eq!(common_prefix(b"abcd", b"abxy"), 2);
    }
}
