<!--
Copyright (C) 2026 Shirofune Security Co., Ltd.
SPDX-License-Identifier: RPL-1.5
Generates the ESE log-replay test fixtures with Windows' ESE: how to run the generator.
-->

# ESE log-replay fixture generator

These files make the fixtures in [`../fixtures/replay/`](../fixtures/replay/): dirty ESE databases
with their transaction logs and checkpoint, plus what Windows' own soft recovery (`esentutl /r`)
makes of them. Everything is written by Windows' ESE (`esent.dll`) through the documented JET API.

| File | Role |
| --- | --- |
| `EseReplayGen.cs` | C# 5 console program (P/Invoke to `esent.dll`): the scenarios, an in-memory model of the committed rows, and a read-only row dump |
| `Build-Generator.ps1` | compiles it with the .NET Framework compiler (`csc.exe`) |
| `Run-Scenario.ps1` | runs one scenario end to end on Windows |
| `Run-All.ps1` | runs every scenario (or `-Only a,b,c`) |
| `package.py` | on any machine: checks a downloaded run and writes the fixture folder (gzip, manifest, README) |

## Running

On Windows (PowerShell 5.1 and .NET Framework 4.x, both part of Windows), with the files copied to
`C:\Temp\ese-replay-claude\gen\`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Temp\ese-replay-claude\gen\Build-Generator.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Temp\ese-replay-claude\gen\Run-All.ps1
# or one scenario, optionally with another engine format version:
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Temp\ese-replay-claude\gen\Run-Scenario.ps1 -Scenario 07-uncommitted-escrow-4k
```

`EseReplayGen.exe list` prints the scenarios. Administrator rights are not needed. For each scenario
`Run-Scenario.ps1`:

1. removes `SeManageVolumePrivilege` from its own token (child processes inherit it), so ESE cannot
   extend files with `SetFileValidData` and leave stale disk content in their unwritten parts;
2. runs `EseReplayGen.exe run <scenario>`: the workload, then `TerminateProcess` on itself (no
   `JetTerm`, no detach), which leaves the database in Dirty Shutdown state;
3. makes the dirty set read-only, records its SHA-256, and saves `esentutl /mh` (database header),
   `/ml` and `/ml /v` (every log file; `/v` dumps every log record) and `/mk` (checkpoint);
4. copies the dirty set to `recovered\` and runs `esentutl /r <base> /l"." /s"." /d"." /o` there,
   then `esentutl /mh` of the result (it must say Clean Shutdown), and checks that the dirty
   originals did not change;
5. dumps every row of the recovered database read-only (`EseReplayGen.exe dump`) and saves
   `esentutl /ms /f#all` (space usage with tree depths);
6. zips `dirty\`, the recovered database and the outputs into `<scenario>\bundle.zip`.

Back on the development machine, unpack each `bundle.zip` to `<raw>/<scenario>/bundle/` and run:

```sh
python3 ese/tests/generate/package.py <raw> ese/tests/fixtures/replay [scenario ...]
```

`package.py` verifies the SHA-256 list made on Windows, refuses any file holding content ESE did
not write (non-zero database pages must carry a valid ESE checksum, non-zero log blocks must be
segments of the file's own generation, other files must not contain text we did not generate),
checks that the generator's model of the committed rows equals the dump of the recovered database,
gzips every file with `gzip -9 -n`, writes `manifest.json` and regenerates
`../fixtures/replay/README.md`.

## How a database is left dirty

The instance runs with logging on (`JET_paramRecovery` "On"), circular logging off, a 3-character
base name, small log files (`JET_paramLogFileSize` 64-256 KB, so there are several generations), a
small cache (`JET_paramCacheSizeMax`) and a small checkpoint depth (`JET_paramCheckpointDepthMax`),
so pages are flushed during the run: some changes are in the database file, the rest only in the
logs, and the checkpoint moves past the first generations. Commits are synchronous (grbit 0), so
committed work is in the logs on disk. Two-phase scenarios first create and fill the database and
shut down cleanly with `JetTerm`, then attach it again in the same process for the workload, as a
long-lived database would be. An uncommitted transaction is left in the logs by opening it in
session B, doing its work, and then committing a small transaction in session A, whose synchronous
commit flushes the log buffer with B's records in it.

The generator keeps a model of the committed rows (each transaction level snapshots it; rollback
restores it), writes it as `expected-dump.jsonl`, and lists every operation of the transaction left
open (`uncommitted` in the manifest).

## Scenarios

| Scenario | Page | Base | Log | What it exercises |
| --- | ---: | --- | ---: | --- |
| `01-inserts-4k` | 4 KB | `edb` | 128 KB | database and table created in the logged run; inserts only (ascending, then random order); several generations, checkpoint past generation 1 |
| `02-splits-3level-4k` | 4 KB | `V01` | 256 KB | ~1.8 KB records with 184-byte binary keys in long-prefix groups, random order: leaf and internal page splits, a 3-level primary tree, a non-unique secondary index |
| `03-updates-8k` | 8 KB | `MSS` | 128 KB | updates of fixed columns of every type (set and NULL), variable columns (grow, shrink, NULL), tagged long values, multi-valued tagged columns (append, replace, remove, clear); a few rolled back |
| `04-deletes-merges-4k` | 4 KB | `edb` | 128 KB | range deletes emptying pages, every third row deleted (merges), a table emptied completely, delete and re-insert of the same key in one transaction, inserts into the freed key range |
| `05-long-values-4k` | 4 KB | `V01` | 128 KB | LongBinary/LongText values of 2-40 KB: insert, replace larger/smaller, append, overwrite a range, `JET_bitSetSizeLV` truncate/extend, forced separation, NULL, delete rows; a rolled-back long-value transaction |
| `06-secondary-indexes-8k` | 8 KB | `edb` | 128 KB | unique, non-unique, descending, multi-column and multi-valued secondary indexes over three tables (one without a primary index); updates of indexed columns |
| `07-uncommitted-escrow-4k` | 4 KB | `MSS` | 128 KB | `JetEscrowUpdate` on Long and LongLong escrow columns with defaults, explicit `JetRollback`, nested transactions (inner rolled back, inner committed with outer rolled back, three levels), an autoincrement table, and session B's transaction open at the crash (inserts, updates, long-value changes, deletes, escrow, an autoincrement insert) interleaved with session A's commits |
| `08-big-transaction-4k` | 4 KB | `edb` | 64 KB | one committed transaction of 500 inserts and 80 updates crossing several log files |
| `09-mixed-4k`, `09-mixed-8k`, `09-mixed-32k` | 4/8/32 KB | `edb` | 128 KB | the same mixed workload (same seed, same committed result) at three page sizes, including an uncommitted transaction at the crash |
| `10-srum-like-4k` | 4 KB | `SRU` | 64 KB | SRUM-like tables (`SruDbIdMapTable`, two provider tables with `AutoIncId`, `TimeStamp`, `AppId`, `UserId` and LongLong counters, a checkpoint row) written in hourly batches with pruning deletes |
| `11-ntds-like-8k` | 8 KB | `edb` | 128 KB | NTDS-like wide table with 48 sparse tagged columns of several types |
| `12-efv-8920-4k`, `12-efv-9060-4k`, `12-efv-9200-4k` | 4 KB | `edb` | 128 KB | a smaller mixed workload with `JET_paramEngineFormatVersion` set, for older log and database formats |
| `13-clean-shutdown-4k` | 4 KB | `edb` | 128 KB | ends with `JetTerm`: clean database, nothing to replay |
| `14-dirty-all-flushed-4k` | 4 KB | `edb` | 128 KB | `JetStopServiceInstance2(JET_bitStopServiceQuiesceCaches)` before the kill: dirty, but every committed change is already in the database file |
| `15-fresh-create-4k` | 4 KB | `edb` | 128 KB | large cache and default checkpoint depth: the checkpoint is still in generation 1, so recovery replays from the database creation |

Each scenario's `manifest.json` in the fixture folder records the parameters, the observed log
generations, checkpoint and log format version, and what the workload did.
