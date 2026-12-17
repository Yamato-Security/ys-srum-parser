# Copyright (C) 2026 Shirofune Security Co., Ltd.
# SPDX-License-Identifier: RPL-1.5
# Generates the ESE log-replay test fixtures with Windows' own ESE: runs every scenario (or the named ones).
#
# Usage (Windows PowerShell 5.1):
#   powershell -NoProfile -ExecutionPolicy Bypass -File Run-All.ps1 [-Root C:\Temp\ese-replay-claude] [-Only 01-inserts-4k,07-uncommitted-escrow-4k]

param(
    [string]$Root = 'C:\Temp\ese-replay-claude',
    [string[]]$Only = @()
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$exe = Join-Path $Root 'gen\EseReplayGen.exe'
$names = & $exe list | ForEach-Object { ($_ -split "`t")[0] }
$Only = @($Only | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
if ($Only.Count -gt 0) { $names = $names | Where-Object { $Only -contains $_ } }
foreach ($n in $names) {
    "=== $n"
    powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'gen\Run-Scenario.ps1') -Scenario $n -Root $Root 2>&1 |
        ForEach-Object { "$_" }
}
