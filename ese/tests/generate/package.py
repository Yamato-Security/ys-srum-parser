#!/usr/bin/env python3
# Copyright (C) 2026 Shirofune Security Co., Ltd.
# SPDX-License-Identifier: RPL-1.5
# Generates the ESE log-replay test fixtures with Windows' ESE: packages the downloaded scenario runs.
"""Package scenario runs into ese/tests/fixtures/replay.

usage: python3 package.py <raw-dir> <out-dir> [scenario ...]

<raw-dir>/<scenario>/bundle/ is bundle.zip from Run-Scenario.ps1, unpacked (dirty/, recovered/,
meta/). For each scenario this verifies the transfer (SHA-256 list made on Windows), scans every
file for content that ESE did not write (stale disk data), checks that the generator's model of the
committed rows equals the rows of the database `esentutl /r` recovered, and writes
<out-dir>/<scenario>/ with every file gzipped (`gzip -9 -n`), the esentutl outputs and manifest.json.
It then rewrites <out-dir>/README.md. Needs only Python 3 and gzip.
"""

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def gzip_to(src, dst):
    with open(dst, 'wb') as out:
        subprocess.run(['gzip', '-9', '-n', '-c', src], stdout=out, check=True)


def text(path):
    with open(path, 'rb') as f:
        return f.read().decode('utf-8', 'replace').replace('\r\n', '\n')


def write_text(path, s):
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(s)


# ------------------------------------------------------------------ stale-content scan

def fold_xor(block):
    """XOR of the little-endian 32-bit words of a power-of-two sized block."""
    v = int.from_bytes(block, 'little')
    bits = len(block) * 8
    while bits > 32:
        bits //= 2
        v = (v & ((1 << bits) - 1)) ^ (v >> bits)
    return v


def scan_database(path, page_size):
    problems = []
    with open(path, 'rb') as f:
        data = f.read()
    extended = page_size >= 16384
    block = page_size // 4 if extended else page_size
    for i in range(2, len(data) // page_size):
        page = data[i * page_size:(i + 1) * page_size]
        if not any(page):
            continue
        flags = struct.unpack_from('<I', page, 36)[0]
        pgno = i - 1
        if flags & 0x2000 == 0:
            problems.append('page %d: old checksum format' % pgno)
            continue
        first = b'\0' * 8 + page[8:block]
        if fold_xor(first) ^ pgno != struct.unpack_from('<I', page, 0)[0]:
            problems.append('page %d: XOR checksum mismatch' % pgno)
        if extended:
            for k, off in enumerate((40, 48, 56)):
                b = page[(k + 1) * block:(k + 2) * block]
                if fold_xor(b) ^ pgno != struct.unpack_from('<I', page, off)[0]:
                    problems.append('page %d block %d: XOR checksum mismatch' % (pgno, k + 1))
    return problems


def scan_log(path):
    problems = []
    with open(path, 'rb') as f:
        data = f.read()
    if not any(data):
        return problems
    gen = struct.unpack_from('<i', data, 4)[0]
    for k in range(1, len(data) // 4096):
        seg = data[k * 4096:(k + 1) * 4096]
        if not any(seg):
            continue
        isec, lgen = struct.unpack_from('<Hi', seg, 10)
        # isec k-1: the shadow copy ESE writes after a partially filled segment
        if isec not in (k, k - 1) or lgen != gen:
            problems.append('block %d: not a log segment of generation %d (isec %d, gen %d)' % (k, gen, isec, lgen))
    return problems


def allowed_words():
    words = set()
    with open(os.path.join(HERE, 'EseReplayGen.cs'), encoding='utf-8') as f:
        words.update(w.lower() for w in re.findall(r'[A-Za-z]+', f.read()))
    # ESE catalog names and strings ESE itself writes
    words.update(w.lower() for w in re.findall(r'[A-Za-z]+', '''
        MSysObjects MSysObjectsShadow MSysObjids MSysLocales MSysDefrag MSysUnicodeFixupVer MSysDatabaseMaintenance
        RootObjects Name Type Id ObjidTable ColtypOrPgnoFDP SpaceUsage Flags PagesOrDensity RootFlag RecordOffset
        LCMapFlags KeyMost LVChunkMax Stats TemplateTable DefaultValue KeyFldIDs VarSegMac ConditionalColumns
        TupleLimits Version SortID CallbackData CallbackDependencies SeparateLV SpaceHints SpaceDeferredLVHints
        LocaleName Temp ese replay claude dirty recovered verify work meta tmp chk log jrs jfm edb dat dit
        LongValues objid CreateTime Computer Sequential'''))
    return words


def word_ok(w, allowed):
    w = w.lower()
    if len(w) < 5 or w in allowed:
        return True
    # one random byte inside a generated label ("payload-") may land on a letter
    for i in range(len(w)):
        if w[:i] + w[i + 1:] in allowed:
            return True
        for c in 'abcdefghijklmnopqrstuvwxyz':
            if w[:i] + c + w[i + 1:] in allowed:
                return True
    return False


def scan_text(path, allowed):
    with open(path, 'rb') as f:
        data = f.read()
    unknown = {}
    runs = [m.group().decode('ascii') for m in re.finditer(rb'[\x20-\x7e]{20,}', data)]
    runs += [m.group().decode('utf-16-le') for m in re.finditer(rb'(?:[\x20-\x7e]\x00){16,}', data)]
    for run in runs:
        for w in re.findall(r'[A-Za-z]+', run):
            if not word_ok(w, allowed):
                unknown.setdefault(w, run[:80])
    return unknown


def scan_file(path, kind, page_size, allowed):
    """Database pages must be all zero or carry a valid ESE checksum, log blocks must be all zero
    or a segment of the file's own generation: such content was written by ESE from its own
    buffers. Files without a verifiable structure must not contain text we did not generate."""
    problems = []
    if kind in ('database', 'recovered-database'):
        problems += scan_database(path, page_size)
    elif kind in ('log', 'reserve-log', 'next-log'):
        problems += scan_log(path)
    if kind not in ('database', 'recovered-database', 'log'):
        unknown = scan_text(path, allowed)
        problems += ['unknown text %r in %r' % (w, ctx) for w, ctx in sorted(unknown.items())]
    return problems


# ------------------------------------------------------------------ esentutl output parsing

def parse_ml(s):
    files = {}
    for m in re.finditer(r'^===== (.+?) =====\n(.*?)(?=^===== |\Z)', s, re.S | re.M):
        name, body = m.group(1), m.group(2)
        d = {}
        g = re.search(r'lGeneration: (\d+)', body)
        if g:
            d['generation'] = int(g.group(1))
        v = re.search(r'Format LGVersion: \(([\d.]+)\)(?: \(generated by (\d+)\))?', body)
        if v:
            d['format_lgversion'] = v.group(1)
            if v.group(2):
                d['generated_by_efv'] = int(v.group(2))
        c = re.search(r'Checkpoint at log creation time: \((0x[0-9A-Fa-f]+),([0-9A-Fa-f]+),([0-9A-Fa-f]+)\)', body)
        if c:
            d['checkpoint_at_creation_generation'] = int(c.group(1), 16)
        lp = re.search(r'Last Lgpos: \((0x[0-9A-Fa-f]+),([0-9A-Fa-f]+),([0-9A-Fa-f]+)\)', body)
        if lp:
            d['last_lgpos'] = '(%s,%s,%s)' % lp.groups()
        d['integrity_check_passed'] = 'Integrity check passed' in body
        e = re.search(r'Operation terminated with error (-?\d+) \(([^,]+)', body)
        if e:
            d['esentutl_error'] = '%s %s' % (e.group(1), e.group(2))
        files[name] = d
    return files


def parse_mh(s):
    d = {}
    for key, pat in (('state', r'State: (.+)'), ('log_required', r'Log Required: (\d+-\d+)'),
                     ('log_committed', r'Log Committed: (\d+-\d+)'), ('log_consistent', r'Log Consistent: (\d+)'),
                     ('format_ulversion', r'Format ulVersion: (\S+)'), ('attached_by_efv', r'attached by (\d+)\)'),
                     ('page_size', r'cbDbPage: (\d+)'), ('dbtime', r'dbtime: (\d+)')):
        m = re.search(pat, s)
        if m:
            v = m.group(1).strip()
            d[key] = int(v) if v.isdigit() else v
    return d


def parse_mk(s):
    m = re.search(r'\n\s*Checkpoint: \((0x[0-9A-Fa-f]+),([0-9A-Fa-f]+),([0-9A-Fa-f]+)\)', s)
    return {'checkpoint': '(%s,%s,%s)' % m.groups(), 'checkpoint_generation': int(m.group(1), 16)} if m else {}


def parse_ms_depths(s):
    lines = s.split('\n')
    hdr = next((i for i, l in enumerate(lines) if l.lstrip().startswith('FullName') and ' Depth' in l), None)
    if hdr is None:
        return []
    end = lines[hdr].index(' Depth') + len(' Depth')
    out = []
    for l in lines[hdr + 1:]:
        tok = l.split()
        if len(tok) < 4 or len(l) < end or tok[2] not in ('Pri', 'Idx', 'LV'):
            continue
        depth = l[end - 6:end].strip()
        if depth.isdigit():
            out.append({'name': tok[0], 'table': tok[1], 'type': tok[2], 'depth': int(depth)})
    return out


# ------------------------------------------------------------------ packaging

def kind_of(name, base, db):
    low = name.lower()
    if low == db.lower():
        return 'database'
    if low == (base + '.chk').lower():
        return 'checkpoint'
    if low.endswith('.jfm'):
        return 'flush-map'
    if low.endswith('.jrs'):
        return 'reserve-log'
    if low == (base + 'tmp.log').lower():
        return 'next-log'
    if low.endswith('.log'):
        return 'log'
    return 'other'


def package(raw, out, name, allowed):
    src = os.path.join(raw, name, 'bundle')
    meta = os.path.join(src, 'meta')
    w = json.load(open(os.path.join(meta, 'workload.json'), encoding='utf-8'))
    base, db, page = w['base_name'], w['database'], w['page_size']

    # transfer check against the list made on Windows
    listed = {}
    for line in text(os.path.join(meta, 'sha256-dirty.txt')).splitlines():
        h, size, fn = line.split(None, 2)
        listed[fn] = (h, int(size))
    dirty = sorted(os.listdir(os.path.join(src, 'dirty')), key=str.lower)
    if sorted(listed, key=str.lower) != dirty:
        raise SystemExit('%s: file list differs from sha256-dirty.txt' % name)
    files = []
    problems = {}
    for fn in dirty:
        p = os.path.join(src, 'dirty', fn)
        h = sha256(p)
        if (h, os.path.getsize(p)) != listed[fn]:
            raise SystemExit('%s: %s differs from the Windows copy' % (name, fn))
        k = kind_of(fn, base, db)
        files.append({'name': fn, 'kind': k, 'size': os.path.getsize(p), 'sha256': h})
        pr = scan_file(p, k, page, allowed)
        if pr:
            problems[fn] = pr
    rec_db = os.path.join(src, 'recovered', db)
    pr = scan_file(rec_db, 'recovered-database', page, allowed)
    if pr:
        problems['recovered/' + db] = pr
    if problems:
        for fn, pr in problems.items():
            for p in pr[:20]:
                print('%s: %s: %s' % (name, fn, p))
        raise SystemExit('%s: content check failed, not packaged' % name)

    expected = sorted(text(os.path.join(meta, 'expected-dump.jsonl')).splitlines())
    actual_text = text(os.path.join(meta, 'dump-recovered.jsonl'))
    actual = sorted(actual_text.splitlines())
    model_ok = expected == actual

    ml = parse_ml(text(os.path.join(meta, 'ml.txt')))
    mk = parse_mk(text(os.path.join(meta, 'mk.txt')))
    mh_dirty = parse_mh(text(os.path.join(meta, 'mh-dirty.txt')))
    mh_rec = parse_mh(text(os.path.join(meta, 'mh-recovered.txt')))
    r_text = text(os.path.join(meta, 'esentutl-r.txt'))
    r_code = int(re.match(r'exit code: (-?\d+)', r_text).group(1))
    depths = parse_ms_depths(text(os.path.join(meta, 'ms-recovered.txt')))

    with open(os.path.join(src, 'dirty', db), 'rb') as f:
        dirty_db = f.read()
    with open(rec_db, 'rb') as f:
        recovered_db = f.read()
    changed = [i for i in range(max(len(dirty_db), len(recovered_db)) // page)
               if dirty_db[i * page:(i + 1) * page] != recovered_db[i * page:(i + 1) * page]]

    gens = sorted(d['generation'] for f, d in ml.items()
                  if 'generation' in d and kind_of(f, base, db) == 'log')
    versions = sorted({d['format_lgversion'] for f, d in ml.items()
                       if 'format_lgversion' in d and kind_of(f, base, db) == 'log'})
    efvs = sorted({d['generated_by_efv'] for f, d in ml.items()
                   if 'generated_by_efv' in d and kind_of(f, base, db) == 'log'})

    dst = os.path.join(out, name)
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    os.makedirs(os.path.join(dst, 'recovered'))
    for f in files:
        gzip_to(os.path.join(src, 'dirty', f['name']), os.path.join(dst, f['name'] + '.gz'))
    gzip_to(rec_db, os.path.join(dst, 'recovered', db + '.gz'))
    for fn in ('mh-dirty.txt', 'mh-recovered.txt', 'ml.txt', 'mk.txt', 'esentutl-r.txt'):
        write_text(os.path.join(dst, fn), text(os.path.join(meta, fn)))
    tmp = os.path.join(dst, '.tmp')
    for fn in ('ml-v.txt', 'dump-recovered.jsonl', 'ms-recovered.txt'):
        write_text(tmp, text(os.path.join(meta, fn)))
        gzip_to(tmp, os.path.join(dst, fn + '.gz'))
    os.remove(tmp)

    m = {
        'scenario': name,
        'description': w['description'],
        'covers': w['covers'],
        'parameters': {
            'page_size': page,
            'base_name': base,
            'database': db,
            'log_file_size_kb': w['log_file_size_kb'],
            'cache_size_max_pages': w['cache_size_max_pages'],
            'checkpoint_depth_max_bytes': w['checkpoint_depth_max_bytes'],
            'engine_format_version_requested': w['engine_format_version_requested'],
            'circular_logging': False,
            'two_phase': w['two_phase'],
            'end': w['end'],
            'seed': w['seed'],
        },
        'observed': {
            'log_generations': [gens[0], gens[-1]] if gens else None,
            'log_generation_count': len(gens),
            'checkpoint': mk.get('checkpoint'),
            'checkpoint_generation': mk.get('checkpoint_generation'),
            'log_format_versions': versions,
            'log_generated_by_efv': efvs,
            'database_header_dirty': mh_dirty,
            'database_header_recovered': mh_rec,
            'esentutl_recovery_exit_code': r_code,
            'recovered_clean': mh_rec.get('state') == 'Clean Shutdown',
            'model_matches_recovered_rows': model_ok,
            'database_size_dirty': len(dirty_db),
            'database_size_recovered': len(recovered_db),
            # file pages (0 and 1 are the header and its shadow copy) that differ after recovery
            'database_file_pages_changed_by_recovery': len(changed),
            'database_data_pages_changed_by_recovery': len([i for i in changed if i >= 2]),
            'recovered_row_dump_sha256': hashlib.sha256(actual_text.encode('utf-8')).hexdigest(),
            'tree_depths_recovered': depths,
            'log_files': ml,
        },
        'workload': {
            'phases': w['phases'],
            'transactions': w['transactions'],
            'operations_executed': w['operations_executed'],
            'operations_committed': w['operations_committed'],
            'notes': w['notes'],
        },
        'expected_rows': w['expected_rows'],
        'uncommitted': w['uncommitted'],
        'schema': w['schema'],
        'files': files + [{'name': 'recovered/' + db, 'kind': 'recovered-database',
                           'size': os.path.getsize(rec_db), 'sha256': sha256(rec_db)}],
    }
    if 'big_transaction' in w:
        m['workload']['big_transaction'] = w['big_transaction']
    write_text(os.path.join(dst, 'manifest.json'), json.dumps(m, indent=1, ensure_ascii=True) + '\n')
    status = 'OK' if (model_ok and m['observed']['recovered_clean'] and r_code == 0) else 'CHECK'
    print('%-28s %s gens %s ckpt %s lg %s rows %s' % (name, status, m['observed']['log_generations'],
                                                   mk.get('checkpoint_generation'), versions, w['expected_rows']))
    return m


README_HEADER = """# ESE log-replay fixtures

Dirty ESE databases with their transaction logs and checkpoint, and the databases Windows' own soft
recovery (`esentutl /r`) made from them. The replay tests open each dirty set, replay the logs in
memory and compare the tables with the recovered database.

## Provenance and licence

We generated every file here ourselves, on 17 December 2026, with Windows' own ESE: Windows 11
(build 26300.10251), `esent.dll` 10.0.26100.10068 and `esentutl.exe` 10.0.26100.8875, running the
generator in [`../../generate/`](../../generate/). The data is synthetic and deterministic (fixed
seeds); no third-party or private data is included. The files are licensed under RPL-1.5, like the
rest of the repository.

The processes that wrote these files ran without `SeManageVolumePrivilege`, so ESE could not extend
files with `SetFileValidData`: the unwritten parts are zero-filled instead of holding stale disk
content. `package.py` checks this: every non-zero database page carries a valid ESE checksum and
every non-zero log block is a segment of its file's own generation.

## Regenerating

On a Windows machine (PowerShell 5.1, .NET Framework 4.x), copy `ese/tests/generate/*.cs` and
`*.ps1` to `C:\\Temp\\ese-replay-claude\\gen\\`, then:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\\Temp\\ese-replay-claude\\gen\\Build-Generator.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File C:\\Temp\\ese-replay-claude\\gen\\Run-All.ps1
```

Copy each `C:\\Temp\\ese-replay-claude\\<scenario>\\bundle.zip` back, unpack it to
`<raw>/<scenario>/bundle/`, and run `python3 ese/tests/generate/package.py <raw> ese/tests/fixtures/replay`.
Timing-dependent details (which pages were flushed before the kill, where the checkpoint stood)
differ between runs; the committed table contents do not.

## Files in a scenario folder

| File | Content |
| --- | --- |
| `<file>.gz` | every file of the dirty set as the killed process left it (database, `<base>.log`, `<base>NNNNN.log`, `<base>.chk`, `<base>res*.jrs`, `<base>tmp.log`, the `.jfm` flush map), `gzip -9 -n` |
| `recovered/<database>.gz` | the database after `esentutl /r <base> /l"." /s"." /d"." /o` on a copy of the dirty set: the expected result |
| `mh-dirty.txt`, `mh-recovered.txt` | `esentutl /mh` of the dirty and the recovered database |
| `ml.txt` | `esentutl /ml` of every log file (and reserve log), one after the other |
| `ml-v.txt.gz` | `esentutl /ml <log> /v`: this esentutl build dumps every log record (LGPOS, type, page, dbtime, data) |
| `mk.txt` | `esentutl /mk <base>.chk` (checkpoint) |
| `esentutl-r.txt` | console output of the recovery |
| `ms-recovered.txt.gz` | `esentutl /ms <recovered> /f#all` (space usage; the `Depth` column gives each tree's depth) |
| `dump-recovered.jsonl.gz` | every row of every user table of the recovered database, read through the JET API in clustered-index order, one JSON object per line |
| `manifest.json` | parameters, what the workload did, expected row counts, the uncommitted transaction's operations, observed log generations, checkpoint and log format, and the SHA-256 of every original file |

`dump-recovered.jsonl` encodes integers as numbers, floating-point and DateTime columns as their
raw bits (`"f8:..."`, `"dt:..."`), GUIDs and Binary columns as hex, text as JSON strings, long
values over 256 bytes (binary) or 512 bytes (text) as `"lv:len=N:sha256=..."`, and multi-valued
columns as arrays; NULL columns are left out. The generator kept a model of every committed change
and the packaging step checked that it equals this dump (`model_matches_recovered_rows`).
"""


def readme(out, manifests):
    rows = []
    for m in manifests:
        p, o = m['parameters'], m['observed']
        g = o['log_generations']
        efv = p['engine_format_version_requested']
        rows.append('| `%s` | %d | `%s` | `%s` | %d | %s | %s | %d | %s | %s | %s | %s | %s |' % (
            m['scenario'], p['page_size'] // 1024, p['base_name'], p['database'], p['log_file_size_kb'],
            '%d-%d' % tuple(g) if g else '-', o['checkpoint_generation'], o['database_data_pages_changed_by_recovery'],
            str(efv) if efv else 'default',
            ', '.join(o['log_format_versions']),
            o['database_header_dirty'].get('format_ulversion', '?'),
            'yes' if (o['recovered_clean'] and o['model_matches_recovered_rows']) else 'NO',
            '; '.join(m['covers'])))
    files = []
    for m in manifests:
        files.append('\n### `%s`\n\n| File | Size | SHA-256 |\n| --- | ---: | --- |' % m['scenario'])
        for f in m['files']:
            files.append('| `%s` | %d | `%s` |' % (f['name'], f['size'], f['sha256']))
    body = README_HEADER + '\n## Scenarios\n\n'
    engines = sorted({e for m in manifests for e in m['observed']['log_generated_by_efv']})
    body += ('All logs were written by engine format version %s (`esentutl /ml`: "generated by"); without '
             '`JET_paramEngineFormatVersion` it writes its newest formats. "Pages changed by recovery" counts the '
             'database pages (header excluded) that differ between the dirty and the recovered file.\n\n'
             % ', '.join(map(str, engines)))
    body += ('| Scenario | Page (KB) | Base | Database | Log (KB) | Generations | Checkpoint gen | Pages changed by recovery | EFV requested | Log format | DB format | Recovered and verified | Exercises |\n'
             '| --- | ---: | --- | --- | ---: | --- | ---: | ---: | --- | --- | --- | --- | --- |\n')
    body += '\n'.join(rows) + '\n\n## SHA-256 of the uncompressed files\n' + '\n'.join(files) + '\n'
    write_text(os.path.join(out, 'README.md'), body)


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    raw, out = sys.argv[1], sys.argv[2]
    names = sys.argv[3:] or sorted(d for d in os.listdir(raw) if os.path.isdir(os.path.join(raw, d, 'bundle')))
    allowed = allowed_words()
    os.makedirs(out, exist_ok=True)
    for n in names:
        package(raw, out, n, allowed)
    manifests = []
    for d in sorted(os.listdir(out)):
        mp = os.path.join(out, d, 'manifest.json')
        if os.path.isfile(mp):
            manifests.append(json.load(open(mp, encoding='utf-8')))
    readme(out, manifests)


if __name__ == '__main__':
    main()
