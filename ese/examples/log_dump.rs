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

//! Dump ESE log files and checkpoint files: headers, segments and records.
//!
//! ```text
//! cargo run -p ys-srum-parser-ese --example log_dump -- [--headers] FILE...
//! ```
//!
//! Each `.log` file's header, the state of each segment and every record
//! (position, type and fields); each `.chk` file's checkpoint. With
//! `--headers`, headers only.

use std::process::ExitCode;

use ese::log::{Checkpoint, LogFile, RecordKind};

fn main() -> ExitCode {
    let mut headers_only = false;
    let mut failed = false;
    for argument in std::env::args().skip(1) {
        if argument == "--headers" {
            headers_only = true;
            continue;
        }
        let bytes = match std::fs::read(&argument) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("{argument}: {error}");
                failed = true;
                continue;
            }
        };
        println!("== {argument}");
        if argument.to_ascii_lowercase().ends_with(".chk") {
            match Checkpoint::parse(&bytes) {
                Ok(checkpoint) => println!("{checkpoint:#?}"),
                Err(error) => {
                    println!("not a usable checkpoint: {error}");
                    failed = true;
                }
            }
            continue;
        }
        let log = match LogFile::parse(&bytes) {
            Ok(log) => log,
            Err(error) => {
                println!("not a usable log file: {error}");
                failed = true;
                continue;
            }
        };
        let header = &log.header;
        println!(
            "generation {} (0x{:x}), version {}, engine {}, {} sectors of {} ({} header), \
             database pages {} bytes, circular logging {}",
            header.generation,
            header.generation,
            header.version,
            header.engine_format_version,
            header.file_sectors,
            header.sector_size,
            header.header_sectors,
            header.page_size,
            header.circular_logging
        );
        println!(
            "created {}, previous generation created {}",
            header
                .created
                .map_or_else(|| "-".to_owned(), |time| time.to_string()),
            header
                .previous_created
                .map_or_else(|| "-".to_owned(), |time| time.to_string())
        );
        println!("signature: {}", header.signature);
        println!("checkpoint when created: {}", header.checkpoint);
        for attachment in &header.attachments {
            println!(
                "attached: dbid {} {} dbtime {:#x} objid {} attached {} consistent {} ({})",
                attachment.dbid,
                attachment.path,
                attachment.database_time,
                attachment.last_object_id,
                attachment.attached_at,
                attachment.consistent_at,
                attachment.database_signature
            );
        }
        let states: Vec<String> = log
            .segments
            .iter()
            .map(|state| format!("{state:?}"))
            .collect();
        println!(
            "segments from sector {}: {}",
            header.header_sectors,
            states.join(" ")
        );
        println!("data ends at {}", log.end());
        if headers_only {
            continue;
        }
        for record in log.records() {
            match record {
                Ok((position, bytes)) => match RecordKind::decode(&bytes) {
                    Ok(kind) => println!("{position} {kind}"),
                    Err(error) => {
                        println!("{position} undecodable ({} bytes): {error}", bytes.len());
                        failed = true;
                    }
                },
                Err(error) => {
                    println!("damaged: {error}");
                    failed = true;
                }
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
