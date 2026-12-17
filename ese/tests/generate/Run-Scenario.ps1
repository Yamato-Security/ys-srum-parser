# Copyright (C) 2026 Shirofune Security Co., Ltd.
# SPDX-License-Identifier: RPL-1.5
# Generates the ESE log-replay test fixtures with Windows' own ESE: runs one scenario end to end.
#
# Usage (Windows PowerShell 5.1, as an administrator is not required):
#   powershell -NoProfile -ExecutionPolicy Bypass -File Run-Scenario.ps1 -Scenario 01-inserts-4k [-Root C:\Temp\ese-replay-claude] [-Efv 9060]
#
# Layout under <Root>\<Scenario>:
#   dirty\       the database, logs, checkpoint and reserve logs exactly as the killed process left them
#                (made read-only before anything else touches them)
#   recovered\   a copy of dirty\ on which `esentutl /r` ran; its database is the expected result
#   verify\      a copy of the recovered database, dumped read-only by the generator and by esentutl /ms
#   meta\        workload.json, expected-dump.jsonl, dump-recovered.jsonl and every esentutl output
#   bundle.zip   dirty\, recovered\<db> and meta\ text files, for download

param(
    [Parameter(Mandatory = $true)][string]$Scenario,
    [string]$Root = 'C:\Temp\ese-replay-claude',
    [int]$Efv = 0
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# ESE extends some files with SetFileValidData when the process may use SeManageVolumePrivilege; the
# unwritten part then holds stale disk content. Remove the privilege from this process's token, so
# the generator and esentutl (child processes inherit the token) get zero-filled files instead.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class EseReplayPriv {
    [StructLayout(LayoutKind.Sequential)] struct LUID { public uint Lo; public int Hi; }
    [StructLayout(LayoutKind.Sequential)] struct TOKEN_PRIVILEGES { public uint Count; public LUID Luid; public uint Attr; }
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state, uint len, IntPtr prev, IntPtr retLen);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    public static int Remove(string name) {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) return Marshal.GetLastWin32Error();
        LUID luid;
        if (!LookupPrivilegeValueW(null, name, out luid)) return Marshal.GetLastWin32Error();
        TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
        tp.Count = 1; tp.Luid = luid; tp.Attr = 4;
        if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return Marshal.GetLastWin32Error();
        return Marshal.GetLastWin32Error();
    }
}
'@
$privResult = [EseReplayPriv]::Remove('SeManageVolumePrivilege')
if ($privResult -ne 0 -and $privResult -ne 1300) { throw "could not remove SeManageVolumePrivilege: $privResult" }
if ((whoami /priv) -match 'SeManageVolumePrivilege') { throw 'SeManageVolumePrivilege is still in the token' }

$exe = Join-Path $Root 'gen\EseReplayGen.exe'
$s = Join-Path $Root $Scenario
if (Test-Path $s) {
    Get-ChildItem $s -Recurse -File | ForEach-Object { $_.IsReadOnly = $false }
    Remove-Item $s -Recurse -Force
}
$dirty = Join-Path $s 'dirty'
$meta = Join-Path $s 'meta'
$rec = Join-Path $s 'recovered'
$ver = Join-Path $s 'verify'
New-Item -ItemType Directory -Force $dirty, $meta, $rec, $ver | Out-Null

function Invoke-Tool([string]$file, [string]$arguments, [string]$cwd, [string]$out) {
    $tmpOut = "$out.stdout"
    $tmpErr = "$out.stderr"
    $p = Start-Process -FilePath $file -ArgumentList $arguments -WorkingDirectory $cwd -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr
    $text = (Get-Content $tmpOut -Raw)
    $errText = (Get-Content $tmpErr -Raw)
    Remove-Item $tmpOut, $tmpErr
    if ($errText) { $text += "`r`n[stderr]`r`n" + $errText }
    if ($null -eq $text) { $text = '' }
    return @{ Code = $p.ExitCode; Text = $text }
}

function Save-Text([string]$path, [string]$text) {
    [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding($false)))
}

function Get-Hashes([string]$dir) {
    Get-ChildItem $dir -File | Sort-Object Name | ForEach-Object {
        '{0}  {1}  {2}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Length, $_.Name
    }
}

$esentutl = Join-Path $env:WINDIR 'System32\esentutl.exe'

# 1. Run the workload; the generator kills itself (TerminateProcess) unless the scenario ends cleanly.
$genArgs = "run $Scenario `"$dirty`" `"$meta`""
if ($Efv -ne 0) { $genArgs += " $Efv" }
$r = Invoke-Tool $exe $genArgs $s (Join-Path $meta 'generator.txt')
Save-Text (Join-Path $meta 'generator.txt') ("exit code: " + $r.Code + "`r`n" + $r.Text)
if (-not (Test-Path (Join-Path $meta 'workload.json'))) { throw "generator failed (exit code $($r.Code)): $($r.Text)" }
$w = Get-Content (Join-Path $meta 'workload.json') -Raw | ConvertFrom-Json
$db = $w.database
$base = $w.base_name
Remove-Item (Join-Path $meta 'tmp') -Recurse -Force -ErrorAction SilentlyContinue

# 2. Protect the dirty set and record its hashes.
Get-ChildItem $dirty -File | ForEach-Object { $_.IsReadOnly = $true }
$before = Get-Hashes $dirty
Save-Text (Join-Path $meta 'sha256-dirty.txt') (($before -join "`r`n") + "`r`n")

# 3. Header, log and checkpoint dumps of the dirty set.
$r = Invoke-Tool $esentutl "/mh `"$dirty\$db`"" $dirty (Join-Path $meta 'mh-dirty.txt')
Save-Text (Join-Path $meta 'mh-dirty.txt') $r.Text
$ml = New-Object Text.StringBuilder
$mlv = New-Object Text.StringBuilder
$logs = Get-ChildItem $dirty -File | Where-Object { $_.Extension -eq '.log' -or $_.Extension -eq '.jrs' } | Sort-Object Name
foreach ($f in $logs) {
    $r = Invoke-Tool $esentutl "/ml `"$($f.FullName)`"" $dirty (Join-Path $meta 'ml.tmp')
    [void]$ml.Append("===== " + $f.Name + " =====`r`n" + $r.Text + "`r`n")
    $r = Invoke-Tool $esentutl "/ml `"$($f.FullName)`" /v" $dirty (Join-Path $meta 'mlv.tmp')
    [void]$mlv.Append("===== " + $f.Name + " =====`r`n" + $r.Text + "`r`n")
}
Save-Text (Join-Path $meta 'ml.txt') $ml.ToString()
Save-Text (Join-Path $meta 'ml-v.txt') $mlv.ToString()
$r = Invoke-Tool $esentutl "/mk `"$dirty\$base.chk`"" $dirty (Join-Path $meta 'mk.txt')
Save-Text (Join-Path $meta 'mk.txt') $r.Text

# 4. Soft recovery on a copy.
Get-ChildItem $dirty -File | ForEach-Object {
    $dst = Join-Path $rec $_.Name
    Copy-Item $_.FullName $dst
    (Get-Item $dst).IsReadOnly = $false
}
$r = Invoke-Tool $esentutl "/r $base /l`".`" /s`".`" /d`".`" /o" $rec (Join-Path $meta 'esentutl-r.txt')
Save-Text (Join-Path $meta 'esentutl-r.txt') ("exit code: " + $r.Code + "`r`n" + $r.Text)
$r = Invoke-Tool $esentutl "/mh `"$rec\$db`"" $rec (Join-Path $meta 'mh-recovered.txt')
Save-Text (Join-Path $meta 'mh-recovered.txt') $r.Text

# 5. The dirty originals must be unchanged.
$after = Get-Hashes $dirty
if (($before -join "`n") -ne ($after -join "`n")) { throw "dirty set changed during recovery" }

# 6. Dump the recovered database (read-only, on a copy) and its space usage.
Copy-Item (Join-Path $rec $db) (Join-Path $ver $db)
$r = Invoke-Tool $exe "dump $Scenario `"$ver\$db`" `"$meta\dump-recovered.jsonl`" `"$ver\work`"" $ver (Join-Path $meta 'dump.txt')
Save-Text (Join-Path $meta 'dump.txt') ("exit code: " + $r.Code + "`r`n" + $r.Text)
$r = Invoke-Tool $esentutl "/ms `"$ver\$db`" /f#all" $ver (Join-Path $meta 'ms-recovered.txt')
Save-Text (Join-Path $meta 'ms-recovered.txt') $r.Text

# 7. Bundle for download.
$bundle = Join-Path $s 'bundle'
New-Item -ItemType Directory -Force "$bundle\dirty", "$bundle\recovered", "$bundle\meta" | Out-Null
Copy-Item "$dirty\*" "$bundle\dirty\"
Copy-Item (Join-Path $rec $db) "$bundle\recovered\"
Get-ChildItem $meta -File | Copy-Item -Destination "$bundle\meta\"
Get-ChildItem $bundle -Recurse -File | ForEach-Object { $_.IsReadOnly = $false }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = Join-Path $s 'bundle.zip'
if (Test-Path $zip) { Remove-Item $zip -Force }
[IO.Compression.ZipFile]::CreateFromDirectory($bundle, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
Remove-Item $bundle -Recurse -Force

"scenario: $Scenario"
"dirty files: " + ((Get-ChildItem $dirty -File | Sort-Object Name | ForEach-Object { $_.Name + '(' + $_.Length + ')' }) -join ' ')
"mh-dirty state: " + ((Select-String -Path (Join-Path $meta 'mh-dirty.txt') -Pattern 'State:' | Select-Object -First 1).Line)
"mh-recovered state: " + ((Select-String -Path (Join-Path $meta 'mh-recovered.txt') -Pattern 'State:' | Select-Object -First 1).Line)
"esentutl /r: " + ((Get-Content (Join-Path $meta 'esentutl-r.txt') | Select-Object -First 1))
"dump: " + ((Get-Content (Join-Path $meta 'dump.txt')) -join ' ')
"bundle: $zip " + (Get-Item $zip).Length
