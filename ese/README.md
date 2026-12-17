# ese

Microsoft ESE ("JET Blue") database files, read without ESE: the System Resource Usage Monitor's `SRUDB.dat`, Internet Explorer and Edge `WebCacheV01.dat`, Windows Search `Windows.edb`, Active Directory `ntds.dit`, File History catalogs and the rest. Read from Joachim Metz's [format documentation](https://github.com/libyal/libesedb/blob/main/documentation/Extensible%20Storage%20Engine%20(ESE)%20Database%20File%20(EDB)%20format.asciidoc) and, for compressed values, Microsoft's [MS-XCA](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/). Read-only, no dependencies, and the file is borrowed, not copied. A dirty database's transaction logs can be replayed in memory, as Windows' own recovery would (see [Transaction logs](#transaction-logs)).

Part of [ys-srum-parser](https://github.com/Yamato-Security/ys-srum-parser), Yamato Security's fork of Sootmark's [ese](https://github.com/Sootmark/ese).

```toml
[dependencies]
ese = { package = "ys-srum-parser-ese", git = "https://github.com/Yamato-Security/ys-srum-parser", rev = "<commit>" }
```

```rust
let file = std::fs::read("SRUDB.dat")?;
let db = ese::Database::open(&file)?;
for table in &db.tables {
    println!("{} (root page {}): {:?}", table.name, table.root_page, table.column_names());
}
let table = db.table("SruDbIdMapTable").ok_or("no such table")?;
let mut rows = db.rows("SruDbIdMapTable")?;
for row in &mut rows {
    println!("{:?} {:?}", row.get(table, "IdIndex"), row.get(table, "IdBlob"));
}
for problem in db.problems.iter().chain(rows.problems()) {
    eprintln!("{problem}");
}
```

## What you get

- `Database::open(bytes)`: the header (format version and revision, page size from 2 to 32 KiB, database state, database time, when it was last shut down cleanly, attached and detached, the Windows version, repair count), from its shadow copy when the first is damaged; and the catalog (`MSysObjects`): every table with its columns (identifier, name, type, codepage, flags, size, record offset, default value), indexes (name, root page, flags, locale, key columns), long value tree and template table.
- `db.rows(table)`: an iterator over the rows in key order (the primary index's), each with the leaf page holding it and one `Value` per column: `Null`, `Bool`, `U8`, `I16`, `U16`, `I32`, `U32`, `I64`, `U64`, `Currency`, `F32`, `F64`, `DateTime` (an OLE automation date, in days), `Guid`, `Text`, `Binary`, `MultiValue`. Rows are read as the iterator advances, never all at once; names compare ignoring ASCII case, as in ESE.
- Pages of both formats: the 40-byte header, and from Windows 7 the 80-byte header of 16 and 32 KiB pages with 15-bit tags and entry flags in the entries; page flags; the tag array; keys sharing the page's prefix; B+-trees walked from the root through branch pages; deleted (defunct) entries skipped.
- Checksums verified on every page read, in the three formats: the original XOR, XOR and ECC (Exchange 2003 SP1, Windows Vista), and XOR and ECC per quarter of 16 and 32 KiB pages. A mismatch is reported; the page is still read.
- Records: fixed columns and their NULL bitmap, variable columns, tagged columns in both layouts (from format revision 9 an offset array, the value's flags byte always present on large pages; before it one column after another), multi-values (offset arrays, long values among them, the two-value form), long values (4 or 8-byte identifiers, segments joined in order), and compressed values: 7-bit ASCII, 7-bit Unicode and Xpress (plain LZ77). Text in UTF-16, Windows-1252 or ASCII, the terminating NULs applications store dropped, 8-bit text stored in a UTF-16 column (as Windows Search does) recognised by its odd size.

## Transaction logs

A database copied from a running system, or left by a crash, is usually in a *dirty shutdown* state: its latest committed changes are only in its transaction logs (`edb*.log`, `SRU*.log`, `MSS*.log`, `V01*.log`, ...) and the checkpoint file (`<base>.chk`). `Database::open_with_logs` replays them in memory, as `esentutl /r` does on a copy, and the database then reads as Windows would see it after recovery. Nothing is written: the pages the logs change are copied into an overlay that the reader consults before the file.

```rust
let file = std::fs::read("SRUDB.dat")?;
let logs = ese::LogSet::from_directory(std::path::Path::new("."), "SRU")?;
let db = ese::Database::open_with_logs(&file, &logs)?;
println!("{}", db.replay.as_ref().unwrap()); // what was replayed, or why not
let recovered = db.recovered_file(); // a clean copy for other tools, if replayed
```

Use `LogSet::for_database(dir, &header)` when the log base name is unknown. It checks headers first
and gives a matching log priority over a matching checkpoint alone. A checkpoint by itself cannot
recover changes. `Database::dirty()` stays true when a dirty database cannot be recovered.
`srum::read_database_with_options` reads SRUM from a database opened with its logs.

- **Reading the logs** (`ese::log`): the log file header (generation, format version, signature, attached databases, checksum), its 4 KiB segments (each with its own checksum and position; a torn segment is read from the shadow copy ESE writes after it, as ESE does), records fragmented across segments, every record type delimited and the ones replay needs decoded; the checkpoint file and its shadow copy. Log files of any 3-character base name, named `<base>.log`, `<base>XXXXX.log` or `<base>XXXXXXXX.log`; spare logs (`<base>tmp.log`, `<base>res*.jrs`) left out. Log format version 8, written from Windows 8 and Windows Server 2012 on (`8.4000.x.y`); version 7 (Windows 7 and older, `LRCHECKSUM` records) is refused with the reason.
- **Compatibility checks.** The reader checks the database header checksum, page sizes, log signature (`signLog`) and replay range. Several databases may share a log stream. A matching database signature (`signDb`) must appear in the starting attachments or an attach or create record. The selected generations must be consecutive and cover the required and committed changes. Each generation identifies its predecessor by creation time and, from `8.4000.x.13`, by segment checksums.
- **Redo**: what ESE's recovery redoes, ported from Microsoft's ESE (`logredo.cxx`, `bt.cxx`, `node.cxx`, `cpage.cxx`, `space.cxx`, `ver.cxx`): node inserts, replaces (whole or as differences), flag deletes and undeletes, deletes, escrow updates, external headers, emptied trees, new pages, trees created (with their space trees) and converted, page splits and merges (with the page images Windows logs, compressed with Xpress or LZ4), and the undo records of transactions rolled back while the database ran. A change is redone only on a page older than it, which must then be exactly at the record's database time before the change (a page that isn't means changes are missing, and the replay stops).
- **Rollback**: changes of transactions still open at the end of the logs (or when the engine restarted within them) are undone, newest first, with the before images the redo kept or the logs recorded (`UndoInfo`), finding each node by its bookmark, as ESE's undo phase does.
- **Reporting** (`ReplayReport`): applied, not needed (clean shutdown), or refused with the reason; where replay started and ended, the generations and the times of their first and last segments, records read, changes redone and changes already in the file, transactions committed and rolled back, pages changed, notes.
- **Refusing rather than guessing**: an unknown or unsupported record type (`Scrub`, `PageMove` and `RootPageMove` of database shrinking, `ShrinkDB`, `TrimDB`, the old `Split`, `Merge` and `ConvertFDP` formats, distributed transactions), a missing generation, a signature mismatch, a damaged segment without a valid shadow, a damaged record, a database page failing its checksum or not at the time the logs expect, a rollback without its before image: each stops the replay with the reason, and the database reads as the file is, as `Database::open` reads it.
- **Tested on a real system**: a dirty Windows 11 `SRUDB.dat` (log format `8.4000.90.200`) from DFIRArtifactMuseum (MIT, `tests/fixtures/museum/NOTICE`) replays to every table and index of the copy Windows recovered.
- **Limits.** `ReplayOptions::max_overlay_bytes` separately limits changed pages held in memory and growth of the recovered copy beyond the input size. Each limit defaults to 1 GiB. `max_records` defaults to 50 million replayed records. `LogSet::from_directory` reads up to 4 GiB of logs and only the two 4 KiB checkpoint headers.

Two examples help debugging: `log_dump` prints log and checkpoint headers, segments and every record (as `esentutl /ml /v` does), and `replay_check` replays a database's logs and compares every table, index and long value with a copy recovered by `esentutl /r`:

```text
cargo run -p ys-srum-parser-ese --example log_dump -- SRU00004.log SRU.chk
cargo run -p ys-srum-parser-ese --example replay_check -- SRUDB.dat <log dir> SRU [recovered SRUDB.dat]
```

## Damage is contained

Evidence is hostile. Only a file that isn't an ESE database, or whose header can't be used (no signature in the header or its shadow, a page size ESE doesn't write, a streaming file), is an error. The rest is listed in `problems` and skipped: a dirty shutdown (unless the database is opened with its logs, the latest changes may be missing), checksum mismatches, pages out of range or past the end of a truncated file, blank pages, cycles in a tree and pages claimed twice (every page is visited at most once per walk), pages of another tree or of a space tree, tags and entries outside their page, records whose header, offsets or values don't fit, values of the wrong size, multi-values and compressed data that don't decode, long values missing or cut short (the bytes before the damage are kept), catalog entries of tables it doesn't define. Nothing is allocated beyond what the input holds, but for long values: each reference to one is read on its own, so a row reads at most 256 MiB of them (`Rows::long_value_limit`), the rest NULL with a problem. Every walk ends.

## Not yet

- Transaction logs of Windows 7 and older (log format version 7), and the record types listed under [Transaction logs](#transaction-logs): refused with the reason.
- Recovery of deleted records (defunct entries, free space, the space trees), and reading index trees (index definitions are read; rows come in primary key order).
- Xpress9, Xpress10 and scrubbed compressed values, reported as unsupported per value; streaming files (`.stm`) and the obsolete SLV columns (their references read as binary).
- Codepages other than 1200, 1252 and 20127 (read as Windows-1252, reported per column).
- Default values aren't put in absent columns (they read NULL, as with libesedb; `Column::default` holds the default).
- Template tables and the tagged layout before format revision 9 follow the documentation, but no openly licensed database exercises them.

## How it's checked

| Check | Result |
|---|---|
| The six ESE databases in [plaso](https://github.com/log2timeline/plaso)'s test data (Apache-2.0, `tests/fixtures/plaso/`): 4 KiB pages (SRUM, a File History catalog) and 32 KiB extended pages at format revisions 0x11, 0x14 and 0x50 (Windows Search, three WebCache databases), clean and dirty, with long values, 7-bit compressed values and compressed multi-values; against libesedb 20240420's reading of every value of every table (its Python binding and `esedbexport`, `tests/oracle/gen.sh`) | 159 tables, 51,041 rows, 1,109,850 values: all match, every page checksum verifies. Two differences are by design and checked: 85,126 NULL fixed values for which libesedb, ignoring the record's NULL bitmap, returns the column's bytes (84,805 the 0x2a filler ESE writes, 321 a priority Windows Search cleared), and 35 binary values in 7-bit Unicode that `esedbexport` decodes one byte per unit (ESE restores two) |
| SIDR's test `Windows.edb` (Apache-2.0, a Windows 10 search index; `tests/fetch-sidr.sh` downloads it at a pinned commit and checksum): Windows 10 compresses some long values without flagging them in the record. They are read as compressed when the segments read plain fall short of the size the long value's root declares, and kept only when they decompress to exactly that size | all 1,182 rows of its property store read without a problem |
| The values plaso's own tests expect from its SRUM, MSIE WebCache and File History plugins on the same files | match |
| Xpress: the examples of [MS-XCA], and streams checked with libfwnt's decoder (`tests/oracle/xpress.py`) | decode |
| Headers unusable or damaged (the shadow copy is read), checksum mismatches, tree cycles, pages claimed twice, out of range or of another tree, blank long value pages, truncated files | each reported, every walk ends |
| Property tests: arbitrary bytes, arbitrary pages behind a real header (small and extended pages), real databases damaged and cut anywhere | no panic, row counts bounded by the input |
| Log replay: 19 scenarios generated with Windows 11's own ESE (`tests/fixtures/replay`, `tests/generate`): inserts, splits to three levels, updates of fixed, variable and multi-valued tagged columns, deletes and merges, long values, secondary indexes, escrow updates, explicit and nested rollbacks, a transaction left open at the crash, a transaction across log files, the checkpoint past the first generations, 4, 8 and 32 KiB pages, SRUM-like and NTDS-like tables, older engine formats (log versions 8.4000.5.16, 8.4000.20.60 and 8.4000.60.140), a clean database and a fully flushed dirty one; each against `esentutl /r` on a copy | every table's rows (every value, long values whole) and every tree's entries (tables, indexes, long values) equal Windows' recovery; the 248 log files' 135,598 records read at the positions and with the types `esentutl /ml /v` lists |
| Damaged logs and databases: bits flipped anywhere in a scenario's logs and database | replay refused with a reason or applied, never a panic |

## Licence

MIT or Apache-2.0, at your option. The test databases are plaso's (Apache-2.0, see `tests/fixtures/plaso/NOTICE`); libesedb and libfwnt (LGPL) are only run to write the expected values, never included. The transaction log reader and replay are ported from Microsoft's [Extensible Storage Engine](https://github.com/microsoft/Extensible-Storage-Engine) (copyright Microsoft Corporation, MIT License, `LICENSE-MIT-ESE`). The log replay fixtures are our own, generated with Windows' ESE (`tests/fixtures/replay/README.md`).
