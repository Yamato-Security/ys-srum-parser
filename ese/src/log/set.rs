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

//! A set of log files and a checkpoint file, as found beside a database,
//! and how they are put in order and checked against each other: one log
//! signature, consecutive generations, each file's record of its
//! predecessor's creation time and (from log format 8.4000.x.13) of the
//! checksums of its predecessor's segments.

use std::borrow::Cow;
use std::fs::{DirEntry, File};
use std::io::{self, Read};
use std::path::Path;

use super::{Checkpoint, HEADER_SIZE, LogError, LogFile, LogFileHeader, Signature};

/// What a file beside a database is, for a log stream of base name `base`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogName {
    /// `<base>.log`: the current generation (its number is in its header).
    Current,
    /// `<base>XXXXX.log` or `<base>XXXXXXXX.log`: a finished generation.
    Generation(u32),
    /// `<base>.chk`: the checkpoint file.
    Checkpoint,
    /// `<base>tmp.log`, the next generation being prepared, or
    /// `<base>resNNNNN.jrs`, a reserve log: never part of the stream.
    Spare,
}

impl LogName {
    /// What `file_name` is for base name `base` (ignoring ASCII case), or
    /// `None` when it isn't a file of that log stream.
    #[must_use]
    pub fn classify(file_name: &str, base: &str) -> Option<Self> {
        let lower = file_name.to_ascii_lowercase();
        let base = base.to_ascii_lowercase();
        let rest = lower.strip_prefix(&base)?;
        if rest == ".log" {
            return Some(Self::Current);
        }
        if rest == ".chk" {
            return Some(Self::Checkpoint);
        }
        let extension = std::path::Path::new(rest)
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or_default();
        if rest == "tmp.log"
            || (rest.starts_with("res") && (extension == "jrs" || extension == "log"))
        {
            return Some(Self::Spare);
        }
        let digits = rest.strip_suffix(".log")?;
        if (digits.len() == 5 || digits.len() == 8)
            && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return u32::from_str_radix(digits, 16).ok().map(Self::Generation);
        }
        None
    }

    /// The 3-character base names of the log streams with files in a list
    /// of file names: the stem of every `???.chk`, `???.log` and
    /// `???XXXXX.log`, upper-cased, sorted, without duplicates.
    #[must_use]
    pub fn base_names<'n>(file_names: impl IntoIterator<Item = &'n str>) -> Vec<String> {
        let mut bases: Vec<String> = file_names
            .into_iter()
            .filter_map(|name| {
                let base = name.get(..3)?;
                if !base.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                    return None;
                }
                match Self::classify(name, base)? {
                    Self::Current | Self::Checkpoint | Self::Generation(_) => {
                        Some(base.to_ascii_uppercase())
                    }
                    Self::Spare => None,
                }
            })
            .collect();
        bases.sort();
        bases.dedup();
        bases
    }
}

/// A log file given to a [`LogSet`]: its name (for messages) and bytes.
#[derive(Debug, Clone)]
struct Entry<'a> {
    name: String,
    bytes: Cow<'a, [u8]>,
}

/// The log files and checkpoint file of one log stream, in any order, as
/// found beside a database. Borrowed or owned.
#[derive(Debug, Clone, Default)]
pub struct LogSet<'a> {
    logs: Vec<Entry<'a>>,
    checkpoint: Option<Entry<'a>>,
}

/// The most bytes of log files [`LogSet::from_directory`] reads: 4 GiB.
pub const MAX_LOG_BYTES: u64 = 4 << 30;

/// A checkpoint only uses the primary header and its shadow.
const CHECKPOINT_BYTES: u64 = (2 * HEADER_SIZE) as u64;

fn directory_entries(directory: &Path) -> io::Result<Vec<DirEntry>> {
    let mut entries = std::fs::read_dir(directory)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(DirEntry::file_name);
    Ok(entries)
}

fn read_prefix(entry: &DirEntry, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(entry.path())?
        .take(limit)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

impl<'a> LogSet<'a> {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a log file named `name` (any of the stream's files; generations
    /// are read from the headers).
    pub fn add_log(&mut self, name: impl Into<String>, bytes: impl Into<Cow<'a, [u8]>>) {
        self.logs.push(Entry {
            name: name.into(),
            bytes: bytes.into(),
        });
    }

    /// Set the checkpoint file.
    pub fn set_checkpoint(&mut self, name: impl Into<String>, bytes: impl Into<Cow<'a, [u8]>>) {
        self.checkpoint = Some(Entry {
            name: name.into(),
            bytes: bytes.into(),
        });
    }

    /// Whether no log file was given.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.logs.is_empty()
    }

    /// The names of the log files given.
    pub fn log_names(&self) -> impl Iterator<Item = &str> {
        self.logs.iter().map(|entry| entry.name.as_str())
    }

    /// The name of the checkpoint file, if given.
    #[must_use]
    pub fn checkpoint_name(&self) -> Option<&str> {
        self.checkpoint.as_ref().map(|entry| entry.name.as_str())
    }

    /// Read the log files (`<base>.log`, `<base>XXXXX.log`,
    /// `<base>XXXXXXXX.log`) and the checkpoint (`<base>.chk`) of base name
    /// `base` in `directory`. Spare logs (`<base>tmp.log`, `<base>res*.jrs`)
    /// are left out.
    ///
    /// # Errors
    /// When the directory or a file can't be read, or the logs add up to
    /// more than [`MAX_LOG_BYTES`].
    pub fn from_directory(directory: &Path, base: &str) -> std::io::Result<LogSet<'static>> {
        let mut set = LogSet::new();
        let mut total = 0u64;
        for entry in directory_entries(directory)? {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(kind) = LogName::classify(&name, base) else {
                continue;
            };
            if kind == LogName::Spare || !entry.file_type()?.is_file() {
                continue;
            }
            if kind == LogName::Checkpoint {
                set.set_checkpoint(name, read_prefix(&entry, CHECKPOINT_BYTES)?);
                continue;
            }

            let file = File::open(entry.path())?;
            let size = file.metadata()?.len();
            total = total.saturating_add(size);
            if total > MAX_LOG_BYTES {
                return Err(io::Error::other(format!(
                    "the log files of {base} add up to more than {MAX_LOG_BYTES} bytes"
                )));
            }
            // Limit the read on the same handle, even if the file grows.
            let mut bytes = Vec::new();
            file.take(size).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != size {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("{name} was truncated during reading"),
                ));
            }
            set.add_log(name, bytes);
        }
        Ok(set)
    }

    /// The log stream of the database whose header is `header`, among the
    /// files of `directory`: of the base names with log or checkpoint files
    /// there (`SRU`, `MSS`, `V01`, `edb`, ...), prefer a matching log header
    /// to a matching checkpoint alone. `None` when neither matches.
    ///
    /// # Errors
    /// When the directory or a file can't be read, or the logs add up to
    /// more than [`MAX_LOG_BYTES`].
    pub fn for_database(
        directory: &Path,
        header: &crate::Header,
    ) -> std::io::Result<Option<LogSet<'static>>> {
        let mut fallback = None;
        for entry in directory_entries(directory)? {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(base) = name
                .get(..3)
                .filter(|base| base.bytes().all(|b| b.is_ascii_alphanumeric()))
            else {
                continue;
            };
            let Some(kind) = LogName::classify(name, base) else {
                continue;
            };
            if kind == LogName::Spare || !entry.file_type()?.is_file() {
                continue;
            }
            // Probe only the headers. Loading an unrelated stream here
            // could exhaust the byte limit before reaching the right one.
            if kind == LogName::Checkpoint {
                if fallback.is_none()
                    && Checkpoint::parse(&read_prefix(&entry, CHECKPOINT_BYTES)?)
                        .is_ok_and(|cp| cp.signature == header.log_signature)
                {
                    fallback = Some(base.to_owned());
                }
            } else if LogFileHeader::parse(&read_prefix(&entry, HEADER_SIZE as u64)?)
                .is_ok_and(|log| log.signature == header.log_signature)
            {
                return Self::from_directory(directory, base).map(Some);
            }
        }
        fallback
            .map(|base| Self::from_directory(directory, &base))
            .transpose()
    }

    /// The checkpoint, parsed, if one was given: an error when it can't be
    /// parsed.
    #[must_use]
    pub fn checkpoint(&self) -> Option<Result<Checkpoint, LogError>> {
        self.checkpoint
            .as_ref()
            .map(|entry| Checkpoint::parse(&entry.bytes))
    }

    /// The log files of log signature `signature`, parsed, in generation
    /// order, and notes on the files left out (other signatures). Every
    /// header must parse. Only matching log bodies are checked, and
    /// generations must not repeat.
    ///
    /// # Errors
    /// When a file of the stream can't be parsed or two files have the same
    /// generation.
    pub fn stream(
        &self,
        signature: &Signature,
    ) -> Result<(Vec<LogFile<'_>>, Vec<String>), LogError> {
        let mut files = Vec::new();
        let mut notes = Vec::new();
        for entry in &self.logs {
            let spare = entry
                .name
                .get(..3)
                .and_then(|base| LogName::classify(&entry.name, base))
                == Some(LogName::Spare);
            if spare {
                notes.push(format!(
                    "{}: left out, a spare log file is not part of the log stream",
                    entry.name
                ));
                continue;
            }
            let named_error = |error| match error {
                LogError::Corrupt { at, reason } => LogError::Corrupt {
                    at,
                    reason: format!("{}: {reason}", entry.name),
                },
                other => LogError::Mismatch(format!("{}: {other}", entry.name)),
            };
            let header = LogFileHeader::parse(&entry.bytes).map_err(named_error)?;
            if header.signature != *signature {
                notes.push(format!(
                    "{}: left out, it belongs to another log stream ({})",
                    entry.name, header.signature
                ));
                continue;
            }
            let file = LogFile::from_header(&entry.bytes, header).map_err(named_error)?;
            if let Some(LogName::Generation(named)) = entry
                .name
                .get(..3)
                .and_then(|base| LogName::classify(&entry.name, base))
                && named != file.generation()
            {
                return Err(LogError::Mismatch(format!(
                    "{} holds generation {:#X}, not the one its name says",
                    entry.name,
                    file.generation()
                )));
            }
            files.push((entry.name.as_str(), file));
        }
        files.sort_by_key(|(_, file)| file.generation());
        for pair in files.windows(2) {
            if pair[0].1.generation() == pair[1].1.generation() {
                return Err(LogError::Mismatch(format!(
                    "{} and {} both hold generation {:#X}",
                    pair[0].0,
                    pair[1].0,
                    pair[0].1.generation()
                )));
            }
        }
        Ok((files.into_iter().map(|(_, file)| file).collect(), notes))
    }
}

/// Check that `next` follows `previous` in one log stream, as ESE checks it
/// when it opens the next generation.
pub(crate) fn check_sequence(previous: &LogFile, next: &LogFile) -> Result<(), LogError> {
    let (p, n) = (&previous.header, &next.header);
    if n.generation != p.generation + 1 {
        return Err(LogError::Mismatch(format!(
            "generation {:#X} is missing between {:#X} and {:#X}",
            p.generation + 1,
            p.generation,
            n.generation
        )));
    }
    let same_second = |a: Option<super::Timestamp>, b: Option<super::Timestamp>| {
        a.map(|time| time.time) == b.map(|time| time.time)
    };
    if !same_second(p.created, n.previous_created) {
        return Err(LogError::Mismatch(format!(
            "generation {:#X} says its predecessor was created at {:?}, generation {:#X} was created \
             at {:?}: not consecutive files of one log stream",
            n.generation,
            n.previous_created.map(|time| time.to_string()),
            p.generation,
            p.created.map(|time| time.to_string())
        )));
    }
    let v = n.version;
    if v.update_minor >= 13 && next.previous_segments_checksum() != 0 {
        let accumulated = previous.segments_checksum();
        if accumulated != next.previous_segments_checksum() {
            return Err(LogError::Mismatch(format!(
                "generation {:#X} records checksum 0x{:016x} for the segments of generation {:#X}, \
                 they give 0x{accumulated:016x}",
                n.generation,
                next.previous_segments_checksum(),
                p.generation
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_classified() {
        assert_eq!(LogName::classify("SRU.log", "sru"), Some(LogName::Current));
        assert_eq!(
            LogName::classify("sru.chk", "SRU"),
            Some(LogName::Checkpoint)
        );
        assert_eq!(
            LogName::classify("SRU0001A.log", "SRU"),
            Some(LogName::Generation(0x1a))
        );
        assert_eq!(
            LogName::classify("edb00000012.log", "edb"),
            Some(LogName::Generation(0x12))
        );
        assert_eq!(LogName::classify("edb0012.log", "edb"), None, "4 digits");
        assert_eq!(LogName::classify("edb0001G.log", "edb"), None, "not hex");
        assert_eq!(LogName::classify("MSStmp.log", "MSS"), Some(LogName::Spare));
        assert_eq!(
            LogName::classify("MSSres00001.jrs", "MSS"),
            Some(LogName::Spare)
        );
        assert_eq!(LogName::classify("Windows.edb", "MSS"), None);
        assert_eq!(
            LogName::base_names(["SRUDB.dat", "SRU.chk", "SRU00004.log", "edbtmp.log", "x"]),
            ["SRU"]
        );
    }
}
