# Changelog

## 1.1.0 - 2026-12-17

### Added
- ESE: transaction logs and soft recovery in memory. `ese::log` reads checkpoint files and log
  files of log format version 8 (Windows 8 and Windows Server 2012 on; any 3-character base name):
  headers, signatures, the generation sequence, attached databases, segment checksums and shadow
  copies, fragmented records and every record type. `Database::open_with_logs` replays a dirty
  database's logs onto an overlay of the pages they change, as Windows' soft recovery (`esentutl
  /r`) does on a copy: committed changes are redone (node operations, splits and merges, trees and
  space trees created, escrow updates, logged undos) where a page's database time says they are
  missing, and transactions left open are rolled back. The file and the logs are only read;
  `Database::recovered_file` writes a clean copy. `ReplayReport` says what was replayed (log
  generations, times, records, changes, transactions committed and rolled back) or why the replay
  was refused: a missing or damaged log, logs of another database, an unsupported record type
  (log format version 7, database shrinking, scrubbing), or a page not as the logs expect. Ported
  from Microsoft's Extensible Storage Engine (MIT, `ese/LICENSE-MIT-ESE`). On 19 scenarios generated
  with Windows 11's own ESE (`ese/tests/fixtures/replay`, generator in `ese/tests/generate`),
  every table, index and long value equals Windows' recovery. Examples `log_dump` and
  `replay_check` dump logs and compare a replay with a recovered copy. (@YamatoSecurity)
- ESE: LZ4-compressed values (compression scheme 7, Windows 11). (@YamatoSecurity)
- ESE: the database header's signatures, log positions and required log generations
  (`Header::database_signature`, `log_signature`, `consistent_position`, `attach_position`,
  `log_generations_required`, `log_generation_committed`, `format_update_minor`), and
  `Database::tree_entries`, a tree's live leaf entries. (@YamatoSecurity)
- ESE: `LogSet::for_database` finds a database's logs and checkpoint in a folder by their log
  signature, and `Database::dirty` says whether changes may still be missing (a dirty shutdown
  without a replay). SRUM: `read_database_with_options` reads a database already open, such as one
  opened with its logs. A replayed database reads as not dirty. Tested on a real system's dirty
  Windows 11 `SRUDB.dat` from DFIRArtifactMuseum (MIT). (@YamatoSecurity)
- ESE replay verifies the database attachment and checkpoint before reporting a clean recovery.
  It rejects mismatched page sizes, bounds recovered file growth and checks record lengths on
  32-bit readers. Log discovery prefers matching logs over an orphaned checkpoint. (@YamatoSecurity)

## 1.0.0 - 2026-12-16

### Changed
- License: ys-srum-parser is now copyright Shirofune Security Co., Ltd. and released under the
  Reciprocal Public License 1.5 (RPL-1.5) instead of MIT OR Apache-2.0. Upstream's code stays under
  MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`). Every Rust file carries the copyright and the
  RPL License Notice; those changed from upstream also name it, with its copyright and license.
  (@YamatoSecurity)
- The crates are named after their repository: `ys-srum-parser` (was `sootmark-srum`; library
  `srum`) and `ys-srum-parser-ese` (was `sootmark-ese`; library `ese`), version 1.0.0, by Florian
  Amette and Zach Mathis (@yamatosecurity), on Rust's 2024 edition, and require Rust 1.99. Depend
  on them as `srum = { package = "ys-srum-parser", … }`. (@YamatoSecurity)

### Fixed
- ESE: leaf pages that no branch page reaches are read. After a dirty shutdown the branch pages on
  disk can be older than the leaves below them; the walk follows sibling links both between
  branch-referenced leaves and past the last one, preserving key order. Only leaves of the same
  tree are accepted, broken links are reported, and empty or defunct-only leaves do not stop the
  chain. Recovery counts include only successfully read leaves. DFIRArtifactMuseum's
  Windows 10 search index (`tests/fixtures/museum`, MIT) has 235 of its 930 property-store rows
  only there. (@YamatoSecurity)

### Added
- ESE: `ValueState`, how each value of a row was read (`Row::states`, `Row::state`): parsed, NULL in
  the database, of a type with no decoding, or stored but not read (damage, with its problem), and
  `Absent` for a name the table hasn't. `Value::Null` stood for all of them. With
  `Rows::keep_raw`, the bytes each value was decoded from (`Row::raw`); none for a NULL.
  (@YamatoSecurity)
- SRUM: `read_with_options` and `Options` (`value_states`, `raw_values`): each entry's `cells`,
  with `Entry::state` and `Entry::raw` by column name. Off by default, so `read` and `read_with`
  keep what they used to. (@YamatoSecurity)

## 0.2.0 (ys-srum-parser)

First version of Yamato Security's fork, of both crates: sootmark-ese 0.1.1 (Sootmark/ese 3570ed9)
and sootmark-srum 0.1.0 (Sootmark/srum aa16800). (@YamatoSecurity)

### sootmark-ese

#### Added
- Column type 18 (`UnsignedLongLong`, Windows 10 and later), read as `Value::U64`; it was an
  unknown type read as binary.
- `Rows::long_value_limit` and `ROW_LONG_VALUE_LIMIT` (256 MiB): the most long value bytes one row
  reads; the long values after it are NULL, with a problem.

#### Fixed
- A damaged or crafted row whose tagged columns referred to one long value many times was given a
  copy of it per reference (a 2.6 KB row became 457 KB with 206 references).
- Xpress match lengths overflowed on 32-bit targets (a panic in debug builds); the additions saturate.

### sootmark-srum

#### Added
- Six more provider tables: energy estimation, tagged energy, and Windows Server 2022's processor
  time, size in bytes, total and used, and network bytes (`Kind`, 14 in all), and `Kind::all`,
  `Kind::table`, `Kind::time_columns` and `Kind::output_name`, a name for each table's output.
- More FILETIME columns read as times by `Entry::times`: the VFU provider's `StartTime` and
  `EndTime`, and the long-term energy table's `EventTimestamp`.
- `Srum::ids` (`SruDbIdMapTable` with each id's type, `IdKind`), `Entry::app_kind`, and `AppName`:
  `!!name!yyyy/MM/dd:HH:mm:ss!x!description` names split into a name, a time and a description.
- `interface_type` and `interface_type_name`: the IANA interface type an `InterfaceLuid` holds
  (`Entry::interface_type`).
- `read_with` and `Context`: account names (`Entry::user_name`) and wireless network names
  (`Entry::profile_name`) from the volume's `SOFTWARE` hive, read by the caller.
- `Srum::dirty`, and `Srum::tables`: every table of the database and the rows it gave.
- `Time`, the crate's own UTC time (OLE dates and FILETIMEs, `to_iso8601`).
- Tests on three real databases (Windows 11 left dirty, Windows 10, Windows Server 2022;
  DFIRArtifactMuseum, MIT), every entry compared with a decoding written independently from
  dissect.esedb's values.

#### Changed
- `TimeStamp` is rounded to the millisecond, as .NET's `DateTime.FromOADate` rounds it.
- `Entry::app` is an `AppName`; a `UserId` resolves only to an id that is a SID.
- `Entry::times` gives `None` for a value that is not a time: 0 and the maximum (sootmark-common's
  not-set and sentinel times) and negative values (left out before).
- No dependency but `sootmark-ese`: sootmark-common's time type is replaced by `Time`.

#### Fixed
- A database without a readable `SruDbIdMapTable` was an error; it is now read, its ids unresolved
  and reported in `problems`.

### Both
- One workspace and one CI (Linux, macOS and Windows; MSRV 1.80; wasm32; cargo-deny) with the
  actions pinned by commit, replacing upstream's per-crate workflows and crates.io publishing.
- Not published (`publish = false`); versions from 0.2.0 are the fork's own.
