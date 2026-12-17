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

//! Merges (`ErrLGRIRedoMerge`, `BTIPerformMerge`): a macro holds one
//! `Merge2` record per level of the tree, top first. At the leaf, the
//! page's live lines move to its left or right sibling (or none move, for
//! an empty page), its deleted lines are dropped, and the sibling links
//! skip it; above, page pointers are deleted or get new keys.

use super::engine::{Engine, Step};
use super::node::{self, Kdf, PREFIX_OVERHEAD};
use super::page::{PAGE_EMPTY, PageBuf};
use super::split::page_image;
use crate::log::RecordKind;

const MERGE_EMPTY_PAGE: u8 = 1;
const MERGE_FULL_RIGHT: u8 = 2;
const MERGE_PARTIAL_RIGHT: u8 = 3;
const MERGE_FULL_LEFT: u8 = 5;
const MERGE_PARTIAL_LEFT: u8 = 6;
const FLAG_KEY_CHANGE: u8 = 0x01;
const FLAG_DELETE_NODE: u8 = 0x02;
const FLAG_EMPTY_PAGE: u8 = 0x04;

// The flags of a merge record, as ESE's `MERGEPATH` keeps them.
#[allow(clippy::struct_excessive_bools)]
struct Level {
    page: PageBuf,
    dbtime_before: u64,
    redo: bool,
    iline: usize,
    key_change: bool,
    delete_node: bool,
    empty_page: bool,
}

struct Sibling {
    page: PageBuf,
    before: u64,
    redo: bool,
}

struct Merge {
    kind: u8,
    left: Option<Sibling>,
    right: Option<Sibling>,
    key_parent_sep: Vec<u8>,
    iline: usize,
    unc_free_dest: u16,
    /// The leaf page's lines, with the prefix each shares on the
    /// destination page; empty when the leaf needs no redo.
    lines: Vec<(Kdf, usize)>,
}

fn right_merge(merge_type: u8) -> bool {
    !matches!(merge_type, MERGE_PARTIAL_LEFT | MERGE_FULL_LEFT)
}

/// Replay a merge macro.
// The steps of ESE's `ErrLGRIRedoMerge` and `ErrLGRIRedoInitializeMerge`,
// in their order.
#[allow(clippy::too_many_lines)]
pub(crate) fn redo(
    engine: &mut Engine<'_>,
    _procid: u16,
    dbtime: u64,
    records: &[Vec<u8>],
) -> Step<()> {
    let position = engine.position;
    let fail = |problem: String| format!("{position} merge at {dbtime:#x}: {problem}");
    let mut levels: Vec<Level> = Vec::new();
    let mut leaf_record = None;
    for bytes in records {
        let kind = RecordKind::decode(bytes).map_err(fail)?;
        let RecordKind::Merge(record) = kind else {
            return Err(fail(format!("unexpected record in a merge macro: {kind}")));
        };
        if record.page.dbtime != dbtime {
            return Err(fail("records of the macro disagree".into()));
        }
        if levels.is_empty() && !engine.macro_applies(record.page.dbid) {
            return Ok(());
        }
        let page = engine.existing(record.page.pgno).map_err(fail)?;
        if let Some(parent) = levels.last_mut() {
            parent.dbtime_before = record.dbtime_parent_before;
        }
        levels.push(Level {
            page,
            dbtime_before: record.page.dbtime_before,
            redo: false,
            iline: usize::from(record.page.iline),
            key_change: record.flags & FLAG_KEY_CHANGE != 0,
            delete_node: record.flags & FLAG_DELETE_NODE != 0,
            empty_page: record.flags & FLAG_EMPTY_PAGE != 0,
        });
        leaf_record = Some(record);
    }
    let record = leaf_record.ok_or_else(|| fail("no merge record".into()))?;
    let leaf_index = levels.len() - 1;
    // ErrLGRIRedoInitializeMerge
    let merge_type = record.merge_type;
    if !matches!(
        merge_type,
        MERGE_EMPTY_PAGE
            | MERGE_FULL_RIGHT
            | MERGE_PARTIAL_RIGHT
            | MERGE_FULL_LEFT
            | MERGE_PARTIAL_LEFT
    ) {
        return Err(fail(format!("merge type {merge_type} is not supported")));
    }
    let has_image = !record.before_image.is_empty();
    let leaf = &levels[leaf_index];
    let mut redo_source = engine
        .need_redo(
            leaf.page.number,
            leaf.page.dbtime(),
            dbtime,
            leaf.dbtime_before,
        )
        .map_err(fail)?;
    let sibling = |engine: &Engine<'_>, pgno: u32, before: u64| -> Step<Option<Sibling>> {
        if pgno == 0 {
            return Ok(None);
        }
        Ok(Some(Sibling {
            page: engine.existing(pgno)?,
            before,
            redo: false,
        }))
    };
    let left = sibling(engine, record.pgno_left, record.dbtime_left_before).map_err(fail)?;
    let right = sibling(engine, record.pgno_right, record.dbtime_right_before).map_err(fail)?;
    let dest = match merge_type {
        MERGE_PARTIAL_LEFT | MERGE_FULL_LEFT => left.as_ref(),
        MERGE_PARTIAL_RIGHT | MERGE_FULL_RIGHT => right.as_ref(),
        _ => None,
    };
    let redo_dest = match dest {
        Some(dest) => engine
            .need_redo(dest.page.number, dest.page.dbtime(), dbtime, dest.before)
            .map_err(fail)?,
        None => false,
    };
    let image_required = matches!(
        merge_type,
        MERGE_PARTIAL_RIGHT | MERGE_FULL_RIGHT | MERGE_PARTIAL_LEFT | MERGE_FULL_LEFT
    );
    if redo_dest && image_required {
        if !redo_source {
            if !has_image {
                return Err(fail(format!(
                    "page {} needs the image of page {} before the merge, which is not logged",
                    dest.map_or(0, |dest| dest.page.number),
                    record.page.pgno
                )));
            }
            let image = page_image(
                record.before_image,
                record.before_image_flags,
                engine.page_size,
            )
            .map_err(fail)?;
            let leaf = &mut levels[leaf_index];
            let fdp_delete = leaf.page.flags() & 0x40000;
            leaf.page = PageBuf::new(record.page.pgno, &image, engine.reserved_tag_format);
            leaf.page.set_dbtime(record.page.dbtime_before);
            let flags = leaf.page.flags() | fdp_delete;
            leaf.page.set_flags(flags);
            redo_source = true;
        }
        if !has_image {
            return Err(fail(
                "a merge whose page image ESE requires is not logged".into(),
            ));
        }
    }
    let mut merge = Merge {
        kind: merge_type,
        left,
        right,
        key_parent_sep: record.key_parent_sep.to_vec(),
        iline: usize::from(record.iline_merge),
        unc_free_dest: record.unc_free_dest,
        lines: Vec::new(),
    };
    if redo_source {
        let leaf = &levels[leaf_index];
        let dest_prefix = if redo_dest {
            let dest = if right_merge(merge_type) {
                merge.right.as_ref()
            } else {
                merge.left.as_ref()
            };
            match dest {
                Some(dest) => node::page_prefix(&dest.page).map_err(fail)?,
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };
        for iline in 0..leaf.page.clines().map_err(fail)? {
            let kdf = node::get(&leaf.page, iline).map_err(fail)?;
            let mut prefix = 0;
            if redo_dest {
                let common = node::common_prefix(&kdf.key, &dest_prefix);
                if common > PREFIX_OVERHEAD {
                    prefix = common;
                }
            }
            merge.lines.push((kdf, prefix));
        }
    }
    // ErrLGIRedoMergeUpgradeLatches
    for level in &mut levels {
        level.redo = engine
            .need_redo(
                level.page.number,
                level.page.dbtime(),
                dbtime,
                level.dbtime_before,
            )
            .map_err(fail)?;
    }
    for sibling in [merge.left.as_mut(), merge.right.as_mut()]
        .into_iter()
        .flatten()
    {
        sibling.redo = engine
            .need_redo(
                sibling.page.number,
                sibling.page.dbtime(),
                dbtime,
                sibling.before,
            )
            .map_err(fail)?;
    }
    // LGIRedoMergeUpdateDbtime
    for level in &mut levels {
        if level.redo {
            level.page.set_dbtime(dbtime);
        }
    }
    for sibling in [merge.left.as_mut(), merge.right.as_mut()]
        .into_iter()
        .flatten()
    {
        if sibling.redo {
            sibling.page.set_dbtime(dbtime);
        }
    }
    perform(&mut levels, &mut merge).map_err(fail)?;
    let mut changed = false;
    for level in levels {
        if level.redo {
            engine.store(level.page)?;
            changed = true;
        }
    }
    for sibling in [merge.left, merge.right].into_iter().flatten() {
        if sibling.redo {
            engine.store(sibling.page)?;
            changed = true;
        }
    }
    if changed {
        engine.report.redone += 1;
    } else {
        engine.report.already_applied += 1;
    }
    Ok(())
}

/// `BTIPerformMerge`, top level first.
fn perform(levels: &mut [Level], merge: &mut Merge) -> Step<()> {
    let leaf = levels.len() - 1;
    for (index, level) in levels.iter_mut().enumerate() {
        if index == leaf {
            if merge.kind != MERGE_EMPTY_PAGE {
                move_nodes(merge)?;
            }
            delete_flag_deleted(level, merge)?;
            if !matches!(merge.kind, MERGE_PARTIAL_RIGHT | MERGE_PARTIAL_LEFT) {
                // BTIMergeFixSiblings
                let left_pgno = merge.left.as_ref().map_or(0, |left| left.page.number);
                let right_pgno = merge.right.as_ref().map_or(0, |right| right.page.number);
                if let Some(left) = merge.left.as_mut()
                    && left.redo
                {
                    left.page.set_next(right_pgno);
                }
                if let Some(right) = merge.right.as_mut()
                    && right.redo
                {
                    right.page.set_prev(left_pgno);
                }
            }
        } else if !level.redo {
            // Nothing on this page.
        } else if merge.kind == MERGE_FULL_LEFT && level.delete_node && level.key_change {
            let left_pgno = merge.left.as_ref().map_or(0, |left| left.page.number);
            node::replace_data(&mut level.page, level.iline, &left_pgno.to_le_bytes(), 0)?;
            let previous = level.iline.checked_sub(1).ok_or("no page pointer before")?;
            level.page.delete(previous)?;
        } else if level.delete_node {
            let null_key = node::get(&level.page, level.iline)?.key.is_empty();
            level.page.delete(level.iline)?;
            if null_key {
                let previous = level.iline.checked_sub(1).ok_or("no page pointer before")?;
                change_key(&mut level.page, previous, &[])?;
            }
        } else if level.key_change {
            let iline = if merge.kind == MERGE_PARTIAL_LEFT {
                level.iline.checked_sub(1).ok_or("no page pointer before")?
            } else {
                level.iline
            };
            let key = merge.key_parent_sep.clone();
            change_key(&mut level.page, iline, &key)?;
        }
        if level.empty_page && level.redo {
            // NDEmptyPage
            if !level.page.is_root() {
                node::set_page_prefix(&mut level.page, &[])?;
            }
            let clines = level.page.clines()?;
            node::bulk_delete(&mut level.page, 0, clines)?;
            let flags = level.page.flags() | PAGE_EMPTY;
            level.page.set_flags(flags);
        }
    }
    Ok(())
}

/// `BTIChangeKeyOfPagePointer`: re-insert a page pointer with a new key.
fn change_key(page: &mut PageBuf, iline: usize, key: &[u8]) -> Step<()> {
    let pointer = node::get(page, iline)?;
    page.delete(iline)?;
    let kdf = Kdf {
        key: key.to_vec(),
        data: pointer.data,
        flags: 0,
        prefix_size: 0,
    };
    let prefix = node::page_prefix(page)?;
    let mut common = node::common_prefix(&prefix, &kdf.key);
    if common <= PREFIX_OVERHEAD {
        common = 0;
    }
    node::insert(page, iline, &kdf, common)
}

/// `BTIMergeMoveNodes`: the live lines move to the destination sibling.
fn move_nodes(merge: &mut Merge) -> Step<()> {
    let right = right_merge(merge.kind);
    let lines = &merge.lines;
    let (dest, start, end) = if right {
        (merge.right.as_mut(), merge.iline, lines.len())
    } else {
        (merge.left.as_mut(), 0, merge.iline + 1)
    };
    let Some(dest) = dest else {
        return Err("a merge into a sibling that is not logged".into());
    };
    if !dest.redo {
        return Ok(());
    }
    if end > lines.len() || start > end {
        return Err(format!(
            "merge of lines {start} to {end} of a page of {}",
            lines.len()
        ));
    }
    let at = if right { 0 } else { dest.page.clines()? };
    for (kdf, prefix) in lines[start..end].iter().rev() {
        if kdf.is_deleted() {
            continue;
        }
        node::insert(&mut dest.page, at, kdf, *prefix)?;
    }
    dest.page
        .set_cb_uncommitted_free(usize::from(merge.unc_free_dest));
    Ok(())
}

/// `BTIMergeDeleteFlagDeletedNodes`: a partial merge removes the lines it
/// moved.
fn delete_flag_deleted(level: &mut Level, merge: &Merge) -> Step<()> {
    if !level.redo {
        return Ok(());
    }
    for iline in (0..level.page.clines()?).rev() {
        let remove = match merge.kind {
            MERGE_PARTIAL_RIGHT => iline >= merge.iline,
            MERGE_PARTIAL_LEFT => iline <= merge.iline,
            _ => false,
        };
        if remove {
            level.page.delete(iline)?;
        }
    }
    Ok(())
}
