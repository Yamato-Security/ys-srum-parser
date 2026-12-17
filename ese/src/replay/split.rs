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

//! Splits (`ErrLGRIRedoSplit`, `BTIPerformSplit`): a macro holds one
//! `Split2` record per level of the tree, top first, and the node
//! operation that caused the split. The split page's lines are rebuilt
//! with the operation in its place (`ErrLGIRedoSplitLineinfo`), moved from
//! the split line on to the new page, the separator key inserted in the
//! parent and the sibling links fixed, on each page that needs redo.

use super::engine::{Engine, Oper, Rce, Step};
use super::node::{self, Bookmark, Kdf, PREFIX_OVERHEAD};
use super::page::{PAGE_LEAF, PageBuf};
use crate::log::record::SplitFields;
use crate::log::{RecordKind, RecordType};

const SPLIT_VERTICAL: u8 = 0;
const SPLIT_RIGHT: u8 = 1;
const SPLIT_APPEND: u8 = 2;
const OPER_NONE: u8 = 0;
const OPER_INSERT: u8 = 1;
const OPER_REPLACE: u8 = 2;
const OPER_FLAG_INSERT_AND_REPLACE: u8 = 3;
/// `fPageFDPDelete`.
const PAGE_FDP_DELETE: u32 = 0x40000;

#[derive(Debug, Clone, Default)]
struct LineInfo {
    kdf: Kdf,
    prefix: usize,
}

struct Split {
    pgno_source: u32,
    pgno_new: u32,
    new_page: PageBuf,
    redo_new: bool,
    right: Option<(PageBuf, bool, u64)>,
    kind: u8,
    oper: u8,
    iline_oper: usize,
    iline_first_moved: usize,
    clines: usize,
    new_page_flags: u32,
    source_flags: u32,
    unc_free_src: i16,
    unc_free_dest: i16,
    iline_prefix_source: i32,
    iline_prefix_new: i32,
    kdf_parent: Option<Kdf>,
    prefix_old: Vec<u8>,
    prefix_new: Vec<u8>,
    lines: Vec<LineInfo>,
}

struct Level {
    page: PageBuf,
    dbtime_before: u64,
    redo: bool,
    split: Option<Split>,
}

/// The node operation done with the split, as the macro logs it.
#[derive(Default)]
struct Operation {
    kdf: Kdf,
    oper: Option<RecordType>,
    rceid1: u32,
    rceid2: u32,
    versioned: bool,
    unique: Option<bool>,
}

/// Whether the split page's image before the split is needed to redo the
/// new page alone (`FBTISplitPageBeforeImageRequired`).
fn before_image_required(
    split_type: u8,
    oper: u8,
    iline_split: usize,
    iline_oper: usize,
    clines: usize,
) -> bool {
    match split_type {
        SPLIT_APPEND => false,
        SPLIT_RIGHT => {
            !(oper == OPER_INSERT && iline_split == iline_oper && iline_split + 1 == clines)
        }
        _ => true,
    }
}

/// A logged page image (`ErrLGIDecompressPreimage`): Xpress-compressed,
/// dehydrated (its tags kept at the end of a shorter buffer), or whole.
pub(crate) fn page_image(image: &[u8], flags: u32, page_size: usize) -> Step<Vec<u8>> {
    let mut bytes = if flags & 0x2 != 0 {
        crate::compression::decompress(image)
            .map_err(|problem| format!("page image does not decompress: {problem}"))?
    } else {
        image.to_vec()
    };
    if flags & 0x1 != 0 {
        // RehydratePage: move the tag array to the end of a whole page.
        let short = bytes.len();
        if short > page_size || short < 40 {
            return Err(format!("dehydrated page image of {short} bytes"));
        }
        let itags = usize::from(u16::from_le_bytes([bytes[34], bytes[35]]) & 0x0fff);
        let tags = itags * 4;
        if tags > short {
            return Err("dehydrated page image with more tags than bytes".into());
        }
        let mut whole = vec![0u8; page_size];
        whole[..short - tags].copy_from_slice(&bytes[..short - tags]);
        whole[page_size - tags..].copy_from_slice(&bytes[short - tags..]);
        let free = u16::from_le_bytes([whole[28], whole[29]]) as usize + (page_size - short);
        whole[28..30].copy_from_slice(&(free as u16).to_le_bytes());
        bytes = whole;
    }
    if bytes.len() != page_size {
        return Err(format!(
            "page image of {} bytes for pages of {page_size}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Replay a split macro.
// The steps of ESE's `ErrLGRIRedoSplit` and `ErrLGIRedoSplitStructures`,
// in their order.
#[allow(clippy::too_many_lines)]
pub(crate) fn redo(
    engine: &mut Engine<'_>,
    procid: u16,
    dbtime: u64,
    records: &[Vec<u8>],
) -> Step<()> {
    let position = engine.position;
    let fail = |problem: String| format!("{position} split at {dbtime:#x}: {problem}");
    let first = RecordKind::decode(&records[0]).map_err(fail)?;
    let RecordKind::Split(first) = first else {
        return Err(fail("the macro does not start with a split".into()));
    };
    if !engine.macro_applies(first.page.dbid) {
        return Ok(());
    }
    let level_of_record = first.page.level;
    let pgno_fdp = first.pgno_fdp;
    let mut unique = first.page.unique();
    let mut levels: Vec<Level> = Vec::new();
    let mut operation = Operation::default();
    for bytes in records {
        let kind = RecordKind::decode(bytes).map_err(fail)?;
        match kind {
            RecordKind::Split(split) => {
                if split.page.dbtime != dbtime || split.pgno_fdp != pgno_fdp {
                    return Err(fail("records of the macro disagree".into()));
                }
                let level = initialize(engine, &split, dbtime).map_err(fail)?;
                if let Some(parent) = levels.last_mut() {
                    parent.dbtime_before = split.dbtime_parent_before;
                }
                levels.push(level);
            }
            RecordKind::Insert {
                node, key, data, ..
            } => {
                operation.kdf = Kdf {
                    key: key.to_vec(),
                    data: data.to_vec(),
                    ..Kdf::default()
                };
                operation.oper = Some(RecordType::Insert);
                operation.rceid1 = node.rceid;
                operation.versioned = node.page.versioned();
                operation.unique = Some(node.page.unique());
            }
            RecordKind::FlagInsertAndReplaceData {
                node,
                rceid_replace,
                key,
                data,
            } => {
                operation.kdf = Kdf {
                    key: key.to_vec(),
                    data: data.to_vec(),
                    ..Kdf::default()
                };
                operation.oper = Some(RecordType::FlagInsertAndReplaceData);
                operation.rceid1 = node.rceid;
                operation.rceid2 = rceid_replace;
                operation.versioned = node.page.versioned();
                operation.unique = Some(node.page.unique());
            }
            RecordKind::Replace {
                node,
                diff: false,
                data,
                ..
            } => {
                operation.kdf.data = data.to_vec();
                operation.oper = Some(RecordType::Replace);
                operation.rceid1 = node.rceid;
                operation.versioned = node.page.versioned();
                operation.unique = Some(node.page.unique());
            }
            other => {
                return Err(fail(format!("unexpected record in a split macro: {other}")));
            }
        }
    }
    if let Some(op_unique) = operation.unique {
        unique = op_unique;
    }
    if levels.is_empty() {
        return Err(fail("no split record".into()));
    }
    // Lines of every level that splits and needs redo, leaf first.
    for index in (0..levels.len()).rev() {
        let kdf = if index + 1 == levels.len() {
            operation.kdf.clone()
        } else {
            levels[index + 1]
                .split
                .as_ref()
                .and_then(|split| split.kdf_parent.clone())
                .unwrap_or_default()
        };
        let level = &levels[index];
        let Some(split) = &level.split else {
            continue;
        };
        let redo_split = engine
            .need_redo(
                split.pgno_source,
                level.page.dbtime(),
                dbtime,
                level.dbtime_before,
            )
            .map_err(fail)?;
        if redo_split || split.redo_new {
            let lines = line_info(&levels[index], redo_split, &kdf).map_err(fail)?;
            if let Some(split) = levels[index].split.as_mut() {
                split.lines = lines;
            }
        }
    }
    // Which pages need redo (ErrLGIRedoSplitUpgradeLatches).
    for level in &mut levels {
        level.redo = engine
            .need_redo(
                level.page.number,
                level.page.dbtime(),
                dbtime,
                level.dbtime_before,
            )
            .map_err(fail)?;
        if let Some(split) = level.split.as_mut()
            && let Some((right, redo, before)) = split.right.as_mut()
        {
            *redo = engine
                .need_redo(right.number, right.dbtime(), dbtime, *before)
                .map_err(fail)?;
        }
    }
    let leaf = levels.len() - 1;
    let mut bm_curr = Bookmark::default();
    let oper = levels[leaf]
        .split
        .as_ref()
        .map_or(OPER_NONE, |split| split.oper);
    let oper_needs_redo = levels[leaf].split.as_ref().is_some_and(|split| {
        if split.iline_oper < split.iline_first_moved {
            levels[leaf].redo
        } else {
            split.redo_new
        }
    });
    if oper == OPER_REPLACE && oper_needs_redo {
        let split = levels[leaf]
            .split
            .as_ref()
            .ok_or_else(|| fail("no split".into()))?;
        let replaced = node::get(&levels[leaf].page, split.iline_oper).map_err(fail)?;
        bm_curr.key = replaced.key;
    } else if oper == OPER_FLAG_INSERT_AND_REPLACE {
        bm_curr = operation.kdf.bookmark(unique);
    }
    // Versions for the operation (ErrLGIRedoSplitCreateVersion).
    if operation.versioned && oper != OPER_NONE {
        let split = levels[leaf]
            .split
            .as_ref()
            .ok_or_else(|| fail("no split".into()))?;
        let replaced_data = if oper_needs_redo && oper != OPER_INSERT {
            Some(
                node::get(&levels[leaf].page, split.iline_oper)
                    .map_err(fail)?
                    .data,
            )
        } else {
            None
        };
        let mut rces = Vec::new();
        let make = |rceid, oper, bookmark, before| Rce {
            rceid,
            level: level_of_record,
            oper,
            pgno_fdp,
            unique,
            bookmark,
            before,
            delta: 0,
            offset: 0,
        };
        if oper == OPER_REPLACE {
            if let Some(before) = replaced_data {
                rces.push(make(
                    operation.rceid1,
                    Oper::Replace,
                    bm_curr.clone(),
                    before,
                ));
            }
        } else {
            let bm = operation.kdf.bookmark(unique);
            rces.push(make(operation.rceid1, Oper::Insert, bm.clone(), Vec::new()));
            if oper == OPER_FLAG_INSERT_AND_REPLACE
                && let Some(before) = replaced_data
            {
                rces.push(make(operation.rceid2, Oper::Replace, bm, before));
            }
        }
        let session = engine.session(procid);
        if session.level == 0 {
            return Err(fail("a versioned split outside a transaction".into()));
        }
        for mut rce in rces {
            rce.level = rce.level.min(session.level);
            session.rces.push(rce);
        }
    }
    // Set the database time on every page that needs redo, then split.
    for level in &mut levels {
        if level.redo {
            level.page.set_dbtime(dbtime);
        }
        if let Some(split) = level.split.as_mut() {
            if split.redo_new {
                split.new_page.set_dbtime(dbtime);
            }
            if let Some((right, true, _)) = split.right.as_mut() {
                right.set_dbtime(dbtime);
            }
        }
    }
    let version = operation.versioned;
    perform(&mut levels, &operation.kdf, &bm_curr, version).map_err(fail)?;
    let mut changed = false;
    for level in levels {
        if level.redo {
            engine.store(level.page)?;
            changed = true;
        }
        if let Some(split) = level.split {
            if split.redo_new {
                engine.store(split.new_page)?;
                changed = true;
            }
            if let Some((right, true, _)) = split.right {
                engine.store(right)?;
                changed = true;
            }
        }
    }
    if changed {
        engine.report.redone += 1;
    } else {
        engine.report.already_applied += 1;
    }
    Ok(())
}

/// `ErrLGRIRedoSplitPath` and `ErrLGRIRedoInitializeSplit`.
#[allow(clippy::too_many_lines)]
fn initialize(engine: &mut Engine<'_>, record: &SplitFields<'_>, dbtime: u64) -> Step<Level> {
    let mut page = engine.existing(record.page.pgno)?;
    if record.pgno_new == 0 {
        return Ok(Level {
            page,
            dbtime_before: record.page.dbtime_before,
            redo: false,
            split: None,
        });
    }
    let clines = usize::from(record.clines);
    let iline_oper = usize::from(record.iline_oper);
    let iline_split = usize::from(record.iline_split);
    if clines > page.page_size() || iline_oper > clines || iline_split > clines {
        return Err(format!(
            "split of {clines} lines at {iline_split}, operation at {iline_oper}"
        ));
    }
    let mut redo_split = engine.need_redo(
        page.number,
        page.dbtime(),
        dbtime,
        record.page.dbtime_before,
    )?;
    let required = before_image_required(
        record.split_type,
        record.split_oper,
        iline_split,
        iline_oper,
        clines,
    );
    let has_image = !record.before_image.is_empty();
    let redo_new = engine.need_new_page(record.pgno_new, dbtime)?;
    if redo_new && !redo_split && required {
        if !has_image {
            return Err(format!(
                "page {} needs the image of page {} before the split, which is not logged",
                record.pgno_new, record.page.pgno
            ));
        }
        let image = page_image(
            record.before_image,
            record.before_image_flags,
            engine.page_size,
        )?;
        let fdp_delete = page.flags() & PAGE_FDP_DELETE;
        page = PageBuf::new(record.page.pgno, &image, engine.reserved_tag_format);
        page.set_dbtime(record.page.dbtime_before);
        let flags = page.flags() | fdp_delete;
        page.set_flags(flags);
        redo_split = true;
    }
    let _ = redo_split;
    let new_page = if redo_new {
        engine.new_page(
            record.pgno_new,
            record.objid_fdp,
            dbtime
                .checked_sub(1)
                .ok_or("split with database time zero")?,
            record.new_page_flags,
        )
    } else {
        engine.read(record.pgno_new)?.unwrap_or_else(|| {
            engine.new_page(record.pgno_new, record.objid_fdp, 0, record.new_page_flags)
        })
    };
    let right = if record.pgno_right != 0 {
        Some((
            engine.existing(record.pgno_right)?,
            false,
            record.dbtime_right_before,
        ))
    } else {
        None
    };
    let kdf_parent = (!record.key_parent.is_empty()).then(|| Kdf {
        key: record.key_parent.to_vec(),
        data: record.page.pgno.to_le_bytes().to_vec(),
        flags: 0,
        prefix_size: 0,
    });
    Ok(Level {
        page,
        dbtime_before: record.page.dbtime_before,
        redo: false,
        split: Some(Split {
            pgno_source: record.page.pgno,
            pgno_new: record.pgno_new,
            new_page,
            redo_new,
            right,
            kind: record.split_type,
            oper: record.split_oper,
            iline_oper,
            iline_first_moved: iline_split,
            clines,
            new_page_flags: record.new_page_flags,
            source_flags: record.split_page_flags,
            unc_free_src: record.unc_free_src,
            unc_free_dest: record.unc_free_dest,
            iline_prefix_source: record.iline_prefix_split,
            iline_prefix_new: record.iline_prefix_new,
            kdf_parent,
            prefix_old: record.prefix_split_old.to_vec(),
            prefix_new: record.prefix_split_new.to_vec(),
            lines: Vec::new(),
        }),
    })
}

/// `ErrLGIRedoSplitLineinfo`: the lines of the split page after the
/// operation, with the prefix each will share on its page.
fn line_info(level: &Level, redo_split: bool, kdf: &Kdf) -> Step<Vec<LineInfo>> {
    let split = level.split.as_ref().ok_or("no split")?;
    let mut lines = vec![LineInfo::default(); split.clines];
    if !redo_split {
        // Only the new page needs redo: it holds the appended node alone.
        if split.clines == 0
            || split.iline_oper != split.clines - 1
            || split.iline_first_moved != split.iline_oper
        {
            return Err("only the new page of a split needs redo, but it is not an append".into());
        }
        lines[split.iline_oper].kdf = kdf.clone();
        if split.iline_prefix_new != -1 {
            lines[split.iline_oper].prefix = kdf.key.len();
        }
        return Ok(lines);
    }
    let mut from = 0usize;
    for (to, line) in lines.iter_mut().enumerate() {
        if to == split.iline_oper && split.oper == OPER_INSERT {
            line.kdf = kdf.clone();
            continue;
        }
        let current = node::get(&level.page, from)?;
        line.kdf = if to == split.iline_oper && split.oper != OPER_NONE {
            Kdf {
                key: current.key,
                data: kdf.data.clone(),
                flags: current.flags,
                prefix_size: current.prefix_size,
            }
        } else {
            current
        };
        from += 1;
    }
    if split.iline_prefix_source != -1 {
        let prefix = &split.prefix_new;
        for line in lines.iter_mut().take(split.iline_first_moved) {
            let common = node::common_prefix(prefix, &line.kdf.key);
            if common > PREFIX_OVERHEAD {
                line.prefix = common;
            }
        }
    }
    if split.redo_new && split.iline_prefix_new != -1 {
        let at = split.iline_first_moved
            + usize::try_from(split.iline_prefix_new).map_err(|_| "bad prefix line")?;
        let prefix = lines
            .get(at)
            .ok_or("prefix line outside the split")?
            .kdf
            .key
            .clone();
        for line in lines.iter_mut().skip(split.iline_first_moved) {
            let common = node::common_prefix(&prefix, &line.kdf.key);
            if common > PREFIX_OVERHEAD {
                line.prefix = common;
            }
        }
    }
    Ok(lines)
}

/// `BTIPerformSplit`, top level first.
fn perform(levels: &mut [Level], kdf: &Kdf, bm_curr: &Bookmark, version: bool) -> Step<()> {
    for index in 0..levels.len() {
        let (upper, lower) = levels.split_at_mut(index + 1);
        let level = &mut upper[index];
        let child = lower.first();
        let Some(split) = level.split.as_mut() else {
            // BTIInsertPgnoNewAndSetPgnoSplit
            if !level.redo {
                continue;
            }
            let child_split = child
                .and_then(|child| child.split.as_ref())
                .ok_or("a parent level without a split below it")?;
            let kdf_parent = child_split.kdf_parent.as_ref().ok_or("no separator key")?;
            let bm = Bookmark {
                key: kdf_parent.key.clone(),
                data: Vec::new(),
            };
            let iline = node::seek_internal_page(&level.page, &bm)?;
            insert_with_page_prefix(&mut level.page, iline, kdf_parent)?;
            node::replace_data(
                &mut level.page,
                iline + 1,
                &child_split.pgno_new.to_le_bytes(),
                0,
            )?;
            continue;
        };
        let child_split = child.and_then(|child| child.split.as_ref());
        let oper_kdf = if split.oper == OPER_NONE {
            None
        } else if split.new_page_flags & PAGE_LEAF != 0 {
            Some(kdf.clone())
        } else {
            Some(
                child_split
                    .and_then(|child| child.kdf_parent.clone())
                    .ok_or("no separator key from the level below")?,
            )
        };
        if split.kind == SPLIT_VERTICAL {
            move_nodes(
                &mut level.page,
                level.redo,
                split,
                oper_kdf.as_ref(),
                bm_curr,
                version,
            )?;
            if level.redo {
                let fdp_delete = level.page.flags() & PAGE_FDP_DELETE;
                level.page.set_flags(split.source_flags | fdp_delete);
                let pointer = Kdf {
                    key: Vec::new(),
                    data: split.pgno_new.to_le_bytes().to_vec(),
                    flags: 0,
                    prefix_size: 0,
                };
                node::insert(&mut level.page, 0, &pointer, 0)?;
            }
            if let Some(child_split) = child_split {
                insert_pgno_new(&mut level.page, level.redo, split, child_split.pgno_new)?;
            }
        } else {
            if split.kind != SPLIT_RIGHT && split.kind != SPLIT_APPEND {
                return Err(format!("split type {}", split.kind));
            }
            move_nodes(
                &mut level.page,
                level.redo,
                split,
                oper_kdf.as_ref(),
                bm_curr,
                version,
            )?;
            if split.new_page_flags & PAGE_LEAF != 0 {
                // BTISplitFixSiblings
                if split.redo_new {
                    split.new_page.set_prev(split.pgno_source);
                }
                if level.redo {
                    level.page.set_next(split.pgno_new);
                }
                if let Some((right, redo_right, _)) = split.right.as_mut() {
                    if *redo_right {
                        right.set_prev(split.pgno_new);
                    }
                    if split.redo_new {
                        let right_pgno = right.number;
                        split.new_page.set_next(right_pgno);
                    }
                }
            } else {
                let child_new = child_split
                    .map(|child| child.pgno_new)
                    .ok_or("an internal split without a split below it")?;
                insert_pgno_new(&mut level.page, level.redo, split, child_new)?;
            }
        }
    }
    Ok(())
}

/// `BTIComputePrefixAndInsert`.
fn insert_with_page_prefix(page: &mut PageBuf, iline: usize, kdf: &Kdf) -> Step<()> {
    let prefix = node::page_prefix(page)?;
    let mut common = node::common_prefix(&prefix, &kdf.key);
    if common <= PREFIX_OVERHEAD {
        common = 0;
    }
    node::insert(page, iline, kdf, common)
}

/// `BTIInsertPgnoNew`: point the line after the operation at the new page
/// of the level below.
fn insert_pgno_new(
    page: &mut PageBuf,
    redo: bool,
    split: &mut Split,
    pgno_new_below: u32,
) -> Step<()> {
    let data = pgno_new_below.to_le_bytes();
    if split.iline_oper + 1 >= split.iline_first_moved {
        if split.redo_new {
            let iline = split.iline_oper + 1 - split.iline_first_moved;
            node::replace_data(&mut split.new_page, iline, &data, 0)?;
        }
    } else if redo {
        node::replace_data(page, split.iline_oper + 1, &data, 0)?;
    }
    Ok(())
}

/// `BTISplitMoveNodes`.
#[allow(clippy::too_many_lines)]
fn move_nodes(
    src: &mut PageBuf,
    src_redo: bool,
    split: &mut Split,
    kdf: Option<&Kdf>,
    bm_curr: &Bookmark,
    version: bool,
) -> Step<()> {
    let insert_count = usize::from(split.oper == OPER_INSERT);
    let oper_line = split
        .lines
        .get(split.iline_oper)
        .cloned()
        .unwrap_or_default();
    let leaf = split.new_page_flags & PAGE_LEAF != 0;
    let mut dest_iline = 0usize;
    if split.iline_prefix_new != -1 && split.redo_new {
        let at = split.iline_first_moved
            + usize::try_from(split.iline_prefix_new).map_err(|_| "bad prefix")?;
        let prefix = split
            .lines
            .get(at)
            .ok_or("prefix line outside the split")?
            .kdf
            .key
            .clone();
        node::set_page_prefix(&mut split.new_page, &prefix)?;
    }
    if split.oper != OPER_NONE && split.iline_oper >= split.iline_first_moved {
        bulk_copy(
            split,
            &mut dest_iline,
            split.iline_first_moved,
            split.iline_oper - split.iline_first_moved,
        )?;
        if split.redo_new {
            if split.oper == OPER_INSERT {
                let kdf = kdf.ok_or("an insert without its node")?;
                node::insert(&mut split.new_page, dest_iline, kdf, oper_line.prefix)?;
            } else {
                node::insert(
                    &mut split.new_page,
                    dest_iline,
                    &oper_line.kdf,
                    oper_line.prefix,
                )?;
                if split.oper != OPER_REPLACE {
                    node::reset_flag(&mut split.new_page, dest_iline, node::DELETED)?;
                }
            }
            if version && leaf {
                node::set_flag(&mut split.new_page, dest_iline, node::VERSION)?;
            }
        }
        dest_iline += 1;
        let after = split.iline_oper + 1;
        let rest = split
            .clines
            .checked_sub(after)
            .ok_or("an operation after the split's last line")?;
        bulk_copy(split, &mut dest_iline, after, rest)?;
        if src_redo {
            let count = (split.clines - split.iline_first_moved)
                .checked_sub(insert_count)
                .ok_or("an insert past the split's lines")?;
            node::bulk_delete(src, split.iline_first_moved, count)?;
        }
        if split.kind != SPLIT_APPEND {
            set_prefix_in_src(src, src_redo, split)?;
        }
    } else {
        bulk_copy(
            split,
            &mut dest_iline,
            split.iline_first_moved,
            split.clines - split.iline_first_moved,
        )?;
        if src_redo {
            let from = split
                .iline_first_moved
                .checked_sub(insert_count)
                .ok_or("an insert before line 0")?;
            node::bulk_delete(src, from, split.clines - split.iline_first_moved)?;
        }
        set_prefix_in_src(src, src_redo, split)?;
        if src_redo {
            let iline = split.iline_oper;
            match split.oper {
                OPER_NONE => {}
                OPER_INSERT => {
                    let kdf = kdf.ok_or("an insert without its node")?;
                    node::insert(src, iline, kdf, oper_line.prefix)?;
                    if version && leaf {
                        node::set_flag(src, iline, node::VERSION)?;
                    }
                }
                _ => {
                    src.delete(iline)?;
                    let kdf = kdf.ok_or("a replace without its data")?;
                    let inserted = Kdf {
                        key: bm_curr.key.clone(),
                        data: kdf.data.clone(),
                        flags: 0,
                        prefix_size: 0,
                    };
                    node::insert(src, iline, &inserted, oper_line.prefix)?;
                    if version && leaf {
                        node::set_flag(src, iline, node::VERSION)?;
                    }
                }
            }
        }
    }
    if leaf {
        if split.redo_new {
            split
                .new_page
                .set_cb_uncommitted_free(split.unc_free_dest.max(0) as usize);
        }
        if src_redo {
            src.set_cb_uncommitted_free(split.unc_free_src.max(0) as usize);
        }
    }
    Ok(())
}

/// `BTISplitBulkCopy`.
fn bulk_copy(split: &mut Split, dest_iline: &mut usize, start: usize, count: usize) -> Step<()> {
    if !split.redo_new {
        return Ok(());
    }
    for iline in start..start + count {
        let line = split
            .lines
            .get(iline)
            .ok_or("a split line outside the split")?
            .clone();
        node::insert(&mut split.new_page, *dest_iline, &line.kdf, line.prefix)?;
        *dest_iline += 1;
    }
    Ok(())
}

/// `BTISplitSetPrefixInSrcPage`: re-store the lines left on the split page
/// against its new prefix.
fn set_prefix_in_src(src: &mut PageBuf, redo: bool, split: &Split) -> Step<()> {
    if !redo {
        return Ok(());
    }
    let old_prefix = split.prefix_old.clone();
    if !old_prefix.is_empty() {
        node::set_page_prefix(src, &[])?;
    }
    let clines = src.clines()?;
    let line_of = |iline: usize| -> Step<&LineInfo> {
        let index = if split.oper != OPER_INSERT || iline < split.iline_oper {
            iline
        } else {
            iline + 1
        };
        split
            .lines
            .get(index)
            .ok_or_else(|| "a line outside the split".to_owned())
    };
    for pass in 0..2 {
        for iline in 0..clines {
            let target = line_of(iline)?.prefix;
            let current = node_prefix_size(src, iline)?;
            let change = if pass == 0 {
                target > current
            } else {
                target < current
            };
            if change {
                node::set_prefix_size(src, iline, target, Some(&old_prefix))?;
            }
        }
    }
    node::set_page_prefix(src, &split.prefix_new)
}

/// The count of key bytes node `iline` shares with the page's prefix,
/// read without the prefix itself.
fn node_prefix_size(page: &PageBuf, iline: usize) -> Step<usize> {
    let (stored, flags) = page.line(iline)?;
    if flags & node::COMPRESSED == 0 {
        return Ok(0);
    }
    let count = crate::bytes::u16_at(stored, 0).ok_or("node cut short")? & 0x1fff;
    Ok(usize::from(count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dehydrated_images_get_their_tags_back_at_the_end() {
        // A 4 KiB page dehydrated to 100 bytes: header, 8 bytes of data, one tag.
        let mut short = vec![0u8; 100];
        short[28..30].copy_from_slice(&10u16.to_le_bytes());
        short[34..36].copy_from_slice(&1u16.to_le_bytes());
        short[96..100].copy_from_slice(&[8, 0, 0, 0]);
        let whole = page_image(&short, 0x1, 4096).unwrap();
        assert_eq!(whole.len(), 4096);
        assert_eq!(&whole[4092..], &[8, 0, 0, 0]);
        assert_eq!(u16::from_le_bytes([whole[28], whole[29]]), 10 + 3996);
        assert!(page_image(&short, 0, 4096).is_err());
    }

    #[test]
    fn only_some_splits_need_the_split_page_image() {
        assert!(!before_image_required(SPLIT_APPEND, OPER_INSERT, 5, 5, 6));
        assert!(!before_image_required(SPLIT_RIGHT, OPER_INSERT, 5, 5, 6));
        assert!(before_image_required(SPLIT_RIGHT, OPER_INSERT, 3, 5, 6));
        assert!(before_image_required(SPLIT_VERTICAL, OPER_NONE, 0, 0, 6));
    }
}
