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

//! Replay a dirty database's logs in memory and compare every table with
//! another copy of the database, recovered by Windows (`esentutl /r`).
//!
//! ```text
//! cargo run -p ys-srum-parser-ese --example replay_check -- DB LOG_DIR BASE [RECOVERED_DB]
//! ```
//!
//! Prints the replay report, then for each table the rows of both and the
//! first differences. Exits with failure when the replay is refused or the
//! tables differ.

use std::path::Path;
use std::process::ExitCode;

use ese::{Database, LogSet, Value};

fn rows(db: &Database, table: &str) -> Vec<Vec<(Value, Option<Vec<u8>>)>> {
    let Ok(rows) = db.rows(table) else {
        return Vec::new();
    };
    rows.keep_raw(true)
        .map(|row| {
            let raw = row.raw;
            row.values.into_iter().zip(raw).collect::<Vec<_>>()
        })
        .collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        eprintln!("usage: replay_check DB LOG_DIR BASE [RECOVERED_DB]");
        return ExitCode::FAILURE;
    }
    let file = match std::fs::read(&args[0]) {
        Ok(file) => file,
        Err(error) => {
            eprintln!("{}: {error}", args[0]);
            return ExitCode::FAILURE;
        }
    };
    let logs = match LogSet::from_directory(Path::new(&args[1]), &args[2]) {
        Ok(logs) => logs,
        Err(error) => {
            eprintln!("{}: {error}", args[1]);
            return ExitCode::FAILURE;
        }
    };
    let db = match Database::open_with_logs(&file, &logs) {
        Ok(db) => db,
        Err(error) => {
            eprintln!("{}: {error}", args[0]);
            return ExitCode::FAILURE;
        }
    };
    let report = db.replay.clone().expect("opened with logs");
    println!("{report}");
    for note in &report.notes {
        println!("note: {note}");
    }
    for rolled in &report.rolled_back {
        println!("rolled back: {rolled:?}");
    }
    for problem in &db.problems {
        println!("problem: {problem}");
    }
    let mut failed = !report.applied();
    let Some(recovered_path) = args.get(3) else {
        return if failed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    };
    let recovered_file = std::fs::read(recovered_path).expect("recovered database");
    let recovered = Database::open(&recovered_file).expect("recovered database opens");
    let mut total = 0usize;
    for table in &recovered.tables {
        let expected = rows(&recovered, &table.name);
        let got = rows(&db, &table.name);
        total += expected.len();
        if expected == got {
            println!("{}: {} rows, equal", table.name, expected.len());
            continue;
        }
        failed = true;
        println!(
            "{}: {} rows recovered by Windows, {} replayed: DIFFERENT",
            table.name,
            expected.len(),
            got.len()
        );
        for (index, (a, b)) in expected.iter().zip(&got).enumerate() {
            if a != b {
                println!(
                    "  first difference at row {index}:\n    windows {a:?}\n    replay  {b:?}"
                );
                break;
            }
        }
    }
    failed |= !compare_trees(&db, &recovered);
    if db.tables.len() != recovered.tables.len() {
        failed = true;
        println!(
            "tables: {} recovered by Windows, {} replayed",
            recovered.tables.len(),
            db.tables.len()
        );
    }
    println!("{total} rows compared");
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Compare every tree's live leaf entries, indexes and long values
/// included; whether all are equal.
fn compare_trees(db: &Database, recovered: &Database) -> bool {
    let mut equal = true;
    let mut trees = 0usize;
    for table in &recovered.tables {
        let mut roots = vec![("rows".to_owned(), table.root_page)];
        if let Some(root) = table.long_value_root {
            roots.push(("long values".to_owned(), root));
        }
        for index in &table.indexes {
            roots.push((format!("index {}", index.name), index.root_page));
        }
        for (what, root) in roots {
            trees += 1;
            let (expected, _) = recovered.tree_entries(root);
            let (got, _) = db.tree_entries(root);
            if expected != got {
                equal = false;
                println!(
                    "{} {what} (page {root}): {} entries recovered by Windows, {} replayed: \
                     DIFFERENT",
                    table.name,
                    expected.len(),
                    got.len()
                );
            }
        }
    }
    println!("{trees} trees compared entry by entry");
    equal
}
