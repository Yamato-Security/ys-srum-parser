# Copyright (C) 2026 Shirofune Security Co., Ltd.
# SPDX-License-Identifier: RPL-1.5
# Generates the ESE log-replay test fixtures with Windows' own ESE: compiles EseReplayGen.cs.
#
# Usage (Windows PowerShell 5.1):
#   powershell -NoProfile -ExecutionPolicy Bypass -File Build-Generator.ps1 [-Root C:\Temp\ese-replay-claude]
# Expects EseReplayGen.cs in <Root>\gen and writes <Root>\gen\EseReplayGen.exe.

param([string]$Root = 'C:\Temp\ese-replay-claude')

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$gen = Join-Path $Root 'gen'
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc /nologo /optimize+ /platform:x64 /warn:4 "/out:$gen\EseReplayGen.exe" "$gen\EseReplayGen.cs"
if ($LASTEXITCODE -ne 0) { throw "csc failed with exit code $LASTEXITCODE" }
"built $gen\EseReplayGen.exe"
