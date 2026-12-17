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

//! Log replay against Windows' own recovery: each scenario of
//! `tests/fixtures/replay` (generated with Windows' ESE, see its README) is a
//! dirty database with its logs and checkpoint, and the same database after
//! `esentutl /r` on a copy. Replaying the logs in memory must give every
//! table the rows of the recovered database, every value and long value
//! included, and every tree (tables, indexes, long values) its entries.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use ese::{Database, LogSet, ReplayOutcome};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/replay")
}

fn gunzip(path: &Path) -> Vec<u8> {
    let compressed = std::fs::read(path).unwrap();
    let mut plain = Vec::new();
    common::gzip::Decoder::new(compressed.as_slice())
        .read_to_end(&mut plain)
        .unwrap();
    plain
}

/// A file name's extension, lower-cased.
fn extension(name: &str) -> String {
    Path::new(name)
        .extension()
        .map_or_else(String::new, |extension| {
            extension.to_string_lossy().to_ascii_lowercase()
        })
}

/// The string value of `"key": "value"` in a manifest.
fn manifest_field(manifest: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\": \"");
    let start = manifest.find(&needle)? + needle.len();
    let end = manifest[start..].find('"')? + start;
    Some(manifest[start..end].to_owned())
}

/// A scenario: its database, its logs and checkpoint by name, and the
/// database Windows recovered.
struct Scenario {
    name: String,
    database: Vec<u8>,
    logs: BTreeMap<String, Vec<u8>>,
    recovered: Vec<u8>,
}

impl Scenario {
    fn load(dir: &Path) -> Self {
        let manifest = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
        let database_name = manifest_field(&manifest, "database").unwrap();
        let base = manifest_field(&manifest, "base_name")
            .unwrap()
            .to_ascii_lowercase();
        let mut logs = BTreeMap::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let Some(plain) = name.strip_suffix(".gz") else {
                continue;
            };
            let lower = plain.to_ascii_lowercase();
            if lower.starts_with(&base)
                && ["log", "chk", "jrs"].contains(&extension(plain).as_str())
            {
                logs.insert(plain.to_owned(), gunzip(&path));
            }
        }
        Self {
            name: dir.file_name().unwrap().to_string_lossy().into_owned(),
            database: gunzip(&dir.join(format!("{database_name}.gz"))),
            logs,
            recovered: gunzip(&dir.join("recovered").join(format!("{database_name}.gz"))),
        }
    }

    /// The logs and checkpoint, as found beside the database.
    fn log_set(&self) -> LogSet<'_> {
        let mut set = LogSet::new();
        for (name, bytes) in &self.logs {
            if extension(name) == "chk" {
                set.set_checkpoint(name.clone(), bytes.as_slice());
            } else if extension(name) == "log" {
                set.add_log(name.clone(), bytes.as_slice());
            }
        }
        set
    }
}

fn scenarios() -> Vec<Scenario> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(fixtures())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.join("manifest.json").is_file())
        .collect();
    dirs.sort();
    dirs.iter().map(|dir| Scenario::load(dir)).collect()
}

/// A row's values, each with the bytes it was read from.
type Row = Vec<(ese::Value, Option<Vec<u8>>)>;

/// Every value of every row (with the bytes each was read from, long values
/// whole), by table.
fn table_rows(db: &Database) -> BTreeMap<String, Vec<Row>> {
    db.tables
        .iter()
        .map(|table| {
            let rows = db
                .rows(&table.name)
                .unwrap()
                .keep_raw(true)
                .map(|row| row.values.into_iter().zip(row.raw).collect())
                .collect();
            (table.name.clone(), rows)
        })
        .collect()
}

/// Every tree's live entries: tables, long values, indexes.
fn tree_entries(db: &Database, reference: &Database) -> BTreeMap<String, Vec<ese::TreeEntry>> {
    let mut trees = BTreeMap::new();
    for table in &reference.tables {
        let mut roots = vec![(format!("{} rows", table.name), table.root_page)];
        if let Some(root) = table.long_value_root {
            roots.push((format!("{} long values", table.name), root));
        }
        for index in &table.indexes {
            roots.push((
                format!("{} index {}", table.name, index.name),
                index.root_page,
            ));
        }
        for (name, root) in roots {
            trees.insert(name, db.tree_entries(root).0);
        }
    }
    trees
}

#[test]
fn replay_matches_windows_recovery_in_every_scenario() {
    let scenarios = scenarios();
    assert!(scenarios.len() >= 15, "{} scenarios", scenarios.len());
    let mut summary = Vec::new();
    for scenario in &scenarios {
        let name = &scenario.name;
        let logs = scenario.log_set();
        let before: Vec<u8> = scenario.database.clone();
        let db = Database::open_with_logs(&scenario.database, &logs).unwrap();
        assert_eq!(scenario.database, before, "{name}: the input changed");
        let report = db.replay.clone().unwrap();
        let recovered = Database::open(&scenario.recovered).unwrap();
        match &report.outcome {
            ReplayOutcome::Applied => {
                assert!(!db.dirty(), "{name}");
                assert!(
                    !db.problems.iter().any(|p| p.contains("dirty shutdown")),
                    "{name}: {:?}",
                    db.problems
                );
            }
            ReplayOutcome::NotNeeded(_) => assert!(
                name.contains("clean"),
                "{name}: no replay for a dirty database: {report}"
            ),
            ReplayOutcome::Refused(reason) => panic!("{name}: replay refused: {reason}"),
        }
        let expected = table_rows(&recovered);
        let got = table_rows(&db);
        assert_eq!(
            expected.keys().collect::<Vec<_>>(),
            got.keys().collect::<Vec<_>>(),
            "{name}: tables"
        );
        let mut rows = 0;
        for (table, expected_rows) in &expected {
            let got_rows = &got[table];
            assert_eq!(
                expected_rows.len(),
                got_rows.len(),
                "{name}: rows of {table}"
            );
            for (index, (a, b)) in expected_rows.iter().zip(got_rows).enumerate() {
                assert_eq!(a, b, "{name}: {table} row {index}");
            }
            rows += expected_rows.len();
        }
        let expected_trees = tree_entries(&recovered, &recovered);
        let got_trees = tree_entries(&db, &recovered);
        assert_eq!(expected_trees, got_trees, "{name}: tree entries");
        // The recovered copy written from the replay reads the same, and
        // says it was shut down cleanly.
        if report.applied() {
            let copy = db.recovered_file().unwrap();
            let reopened = Database::open(&copy).unwrap();
            assert_eq!(reopened.header.state, ese::DatabaseState::CleanShutdown);
            assert_eq!(table_rows(&reopened), got, "{name}: recovered copy");
        }
        summary.push(format!(
            "{name}: {rows} rows in {} tables, {} trees equal; {} records, {} redone, {} rolled \
             back",
            expected.len(),
            expected_trees.len(),
            report.records,
            report.redone,
            report.rolled_back.len()
        ));
    }
    for line in summary {
        eprintln!("{line}");
    }
}

#[test]
fn without_logs_the_dirty_databases_lack_what_the_logs_hold() {
    // The replay is not a no-op: in most scenarios the file alone reads
    // differently from Windows' recovery.
    let mut differing = 0;
    for scenario in scenarios() {
        let dirty = Database::open(&scenario.database).unwrap();
        let recovered = Database::open(&scenario.recovered).unwrap();
        if table_rows(&dirty) != table_rows(&recovered) {
            differing += 1;
        }
    }
    assert!(
        differing >= 10,
        "{differing} scenarios differ without replay"
    );
}

#[test]
fn missing_or_foreign_logs_are_refused_with_the_reason() {
    let scenario = scenarios()
        .into_iter()
        .find(|scenario| scenario.name.starts_with("07-"))
        .unwrap();
    // No logs at all.
    let db = Database::open_with_logs(&scenario.database, &LogSet::new()).unwrap();
    let report = db.replay.unwrap();
    assert!(
        matches!(&report.outcome, ReplayOutcome::Refused(reason) if reason.contains("no log file")),
        "{report}"
    );
    // A generation missing from the middle.
    let mut set = LogSet::new();
    let mut skipped = None;
    for (name, bytes) in &scenario.logs {
        let lower = name.to_ascii_lowercase();
        if extension(name) == "chk" {
            set.set_checkpoint(name.clone(), bytes.as_slice());
        } else if extension(name) == "log" && !lower.contains("tmp") {
            if skipped.is_none() && lower.contains("00008") {
                skipped = Some(name.clone());
                continue;
            }
            set.add_log(name.clone(), bytes.as_slice());
        }
    }
    assert!(skipped.is_some());
    let db = Database::open_with_logs(&scenario.database, &set).unwrap();
    let report = db.replay.unwrap();
    assert!(
        matches!(&report.outcome, ReplayOutcome::Refused(reason) if reason.contains("missing")),
        "{report}"
    );
    // The logs of another database.
    let other = scenarios()
        .into_iter()
        .find(|scenario| scenario.name.starts_with("01-"))
        .unwrap();
    let db = Database::open_with_logs(&scenario.database, &other.log_set()).unwrap();
    let report = db.replay.clone().unwrap();
    assert!(
        matches!(report.outcome, ReplayOutcome::Refused(_)),
        "{report}"
    );
    // Refused, the database reads as the file is, still dirty, and says why.
    assert!(db.dirty());
    assert!(
        db.problems.iter().any(|p| p.starts_with("dirty shutdown"))
            && db
                .problems
                .iter()
                .any(|p| p.starts_with("log replay refused")),
        "{:?}",
        db.problems
    );
    let plain = Database::open(&scenario.database).unwrap();
    assert_eq!(table_rows(&db), table_rows(&plain));
}

#[test]
fn damaged_logs_and_pages_never_panic() {
    // Flip bytes anywhere in a small scenario's logs and database: the
    // replay is refused with a reason or applied, never a panic.
    let scenario = scenarios()
        .into_iter()
        .find(|scenario| scenario.name.starts_with("07-"))
        .unwrap();
    let names: Vec<&String> = scenario.logs.keys().collect();
    let mut seed = 0x5eed_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..300 {
        let mut database = scenario.database.clone();
        let mut logs = scenario.logs.clone();
        for _ in 0..=(next() % 4) {
            let pick = (next() % (names.len() as u64 + 1)) as usize;
            let target = if pick == names.len() {
                &mut database
            } else {
                logs.get_mut(names[pick]).unwrap()
            };
            let at = (next() % target.len() as u64) as usize;
            target[at] ^= 1 << (next() % 8);
        }
        let mut set = LogSet::new();
        for (name, bytes) in &logs {
            if extension(name) == "chk" {
                set.set_checkpoint(name.clone(), bytes.as_slice());
            } else if extension(name) == "log" {
                set.add_log(name.clone(), bytes.as_slice());
            }
        }
        if let Ok(db) = Database::open_with_logs(&database, &set) {
            for table in &db.tables {
                let _ = db.rows(&table.name).map(Iterator::count);
            }
        }
    }
}

/// Edit one header word while retaining a valid ESE XOR checksum. This
/// models a valid file from a different acquisition of the same stream.
fn set_header_word(header: &mut [u8], offset: usize, value: u32) {
    let get = |pos| u32::from_le_bytes(header[pos..pos + 4].try_into().unwrap());
    let checksum = get(0) ^ get(offset) ^ value;
    header[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    header[..4].copy_from_slice(&checksum.to_le_bytes());
}

/// A refused replay must not mark the database clean, export a recovered
/// copy, or let any pages of the attempted replay leak into the reader.
fn assert_refused(scenario: &Scenario, reason: &str) {
    let logs = scenario.log_set();
    let db = Database::open_with_logs(&scenario.database, &logs).unwrap();
    let report = db.replay.as_ref().unwrap();
    assert!(
        matches!(&report.outcome, ReplayOutcome::Refused(message) if message.contains(reason)),
        "expected refusal mentioning {reason:?}, got {report}"
    );
    assert!(db.dirty());
    assert!(db.recovered_file().is_none());
    let plain = Database::open(&scenario.database).unwrap();
    assert_eq!(table_rows(&db), table_rows(&plain));
}

#[test]
fn a_shared_log_signature_does_not_identify_an_attached_database() {
    let mut scenario = Scenario::load(&fixtures().join("01-inserts-4k"));
    // Another database can share this instance's logs without having
    // been attached to the instance anywhere in the available range.
    for page in scenario
        .database
        .as_chunks_mut::<4096>()
        .0
        .iter_mut()
        .take(2)
    {
        set_header_word(page, 24, 1);
    }
    assert_refused(&scenario, "database signature");
}

#[test]
fn a_damaged_database_header_cannot_be_resealed_as_clean() {
    let mut scenario = Scenario::load(&fixtures().join("01-inserts-4k"));
    scenario.database[24] ^= 1;
    assert_refused(&scenario, "header checksum");
}

#[test]
fn a_damaged_shadow_is_rebuilt_from_the_verified_primary_header() {
    let mut scenario = Scenario::load(&fixtures().join("01-inserts-4k"));
    scenario.database[4096 + 24] ^= 1;
    let db = Database::open_with_logs(&scenario.database, &scenario.log_set()).unwrap();
    let copy = db.recovered_file().unwrap();
    assert_eq!(&copy[..4096], &copy[4096..8192]);
}

#[test]
fn a_log_stream_ending_before_attachment_is_refused() {
    let mut scenario = Scenario::load(&fixtures().join("01-inserts-4k"));
    for page in scenario
        .database
        .as_chunks_mut::<4096>()
        .0
        .iter_mut()
        .take(2)
    {
        set_header_word(page, 84, 8);
    }
    assert_refused(&scenario, "attach");
}

#[test]
fn a_checkpoint_outside_the_record_stream_cannot_skip_redo() {
    for position in [0xfffe_0000, 0x0001_0001] {
        let mut scenario = Scenario::load(&fixtures().join("15-fresh-create-4k"));
        let checkpoint = scenario.logs.get_mut("edb.chk").unwrap();
        set_header_word(checkpoint, 12, position);
        assert_refused(&scenario, "checkpoint");
    }
}

#[test]
fn database_and_log_page_sizes_must_agree() {
    let mut scenario = Scenario::load(&fixtures().join("01-inserts-4k"));
    let log = scenario.logs.get_mut("edb.log").unwrap();
    let sectors = u32::from(u16::from_le_bytes(log[12..14].try_into().unwrap()));
    set_header_word(log, 12, (8192 << 16) | sectors);
    assert_refused(&scenario, "page size");
}

#[test]
fn only_matching_log_bodies_are_required_to_be_intact() {
    let mut scenario = Scenario::load(&fixtures().join("01-inserts-4k"));
    let mut other = gunzip(&fixtures().join("02-splits-3level-4k/V01.log.gz"));
    other.truncate(4096); // valid header from a different log stream
    scenario.logs.insert("edb000ff.log".to_owned(), other);
    let db = Database::open_with_logs(&scenario.database, &scenario.log_set()).unwrap();
    let report = db.replay.as_ref().unwrap();
    assert!(report.applied(), "{report}");
    assert!(report.notes.iter().any(|s| s.contains("edb000ff.log")));
    assert_eq!(
        table_rows(&db),
        table_rows(&Database::open(&scenario.recovered).unwrap())
    );

    scenario.logs.get_mut("edb.log").unwrap().truncate(4096);
    assert_refused(&scenario, "edb.log");
}

#[test]
fn matching_logs_take_priority_over_an_orphan_checkpoint() {
    let scenario = Scenario::load(&fixtures().join("01-inserts-4k"));
    let db = Database::open(&scenario.database).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "ese-log-discovery-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("AAA.chk"), &scenario.logs["edb.chk"]).unwrap();
    for (name, bytes) in &scenario.logs {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    let logs = LogSet::for_database(&dir, &db.header).unwrap().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(logs.checkpoint_name(), Some("edb.chk"));
    let replayed = Database::open_with_logs(&scenario.database, &logs).unwrap();
    assert!(!replayed.dirty());
    assert_eq!(
        table_rows(&replayed),
        table_rows(&Database::open(&scenario.recovered).unwrap())
    );
}
