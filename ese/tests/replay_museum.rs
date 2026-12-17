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

//! Log replay on a real system's database (DFIRArtifactMuseum, MIT,
//! `tests/fixtures/museum/NOTICE`): a Windows 11 `SRUDB.dat` left dirty with
//! its logs and checkpoint. Replay must read as the copy Windows recovered.

use std::io::Read;
use std::path::Path;

use ese::{Database, LogSet, ReplayOutcome};

fn gunzip(path: &Path) -> Vec<u8> {
    let compressed = std::fs::read(path).unwrap();
    let mut plain = Vec::new();
    common::gzip::Decoder::new(compressed.as_slice())
        .read_to_end(&mut plain)
        .unwrap();
    plain
}

/// Replay the set in `dir` and compare it with `recovered/<database>`:
/// tables read, rows compared and log records replayed.
fn check(dir: &str, database: &str, logs: &[&str], checkpoint: &str) -> (usize, usize, u64) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/museum")
        .join(dir);
    let file = gunzip(&dir.join(format!("{database}.gz")));
    let log_bytes: Vec<(String, Vec<u8>)> = logs
        .iter()
        .map(|name| ((*name).to_owned(), gunzip(&dir.join(format!("{name}.gz")))))
        .collect();
    let checkpoint_bytes = gunzip(&dir.join(format!("{checkpoint}.gz")));
    let mut set = LogSet::new();
    for (name, bytes) in &log_bytes {
        set.add_log(name.clone(), bytes.as_slice());
    }
    set.set_checkpoint(checkpoint, checkpoint_bytes.as_slice());
    let db = Database::open_with_logs(&file, &set).unwrap();
    let report = db.replay.clone().unwrap();
    assert_eq!(report.outcome, ReplayOutcome::Applied, "{report}");
    let recovered_file = gunzip(&dir.join("recovered").join(format!("{database}.gz")));
    let recovered = Database::open(&recovered_file).unwrap();
    assert_eq!(db.tables.len(), recovered.tables.len());
    let mut rows = 0;
    for table in &recovered.tables {
        let read = |db: &Database| -> Vec<_> {
            db.rows(&table.name)
                .unwrap()
                .keep_raw(true)
                .map(|row| row.raw)
                .collect()
        };
        let expected = read(&recovered);
        assert_eq!(read(&db), expected, "{}", table.name);
        rows += expected.len();
        for index in &table.indexes {
            assert_eq!(
                db.tree_entries(index.root_page).0,
                recovered.tree_entries(index.root_page).0,
                "{} index {}",
                table.name,
                index.name
            );
        }
    }
    (recovered.tables.len(), rows, report.records)
}

#[test]
fn a_windows_11_srum_database_replays_as_windows_recovers_it() {
    let logs = ["SRU.log", "SRU00059.log", "SRU0005A.log", "SRU0005B.log"];
    let (tables, rows, records) = check("srum-win11", "SRUDB.dat", &logs, "SRU.chk");
    assert!(tables > 10, "{tables}");
    assert_eq!(rows, 4034);
    assert!(records > 0);
}
