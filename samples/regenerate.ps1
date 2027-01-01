# Writes the sample outputs in samples/ again (demo-bank, demo-bank-filled, honest-coverage, react-native). No network.
#
#   pwsh samples/regenerate.ps1 [-CorpusCache <folder>] [-ToolVersion 0.1.0]
#
# The Flutter app of honest-coverage comes from the corpus folder: -CorpusCache, else $env:CBOMATIC_CORPUS_CACHE, else
# ~/.cache/cbomatic-corpus (corpus/fetch.ps1 fills it). -ToolVersion is the version printed in the samples of a release.
# Linux twin: samples/regenerate.sh. Then: .\gradlew.bat :cli:test --tests "*SamplesTest*"
param(
    [string]$CorpusCache,
    [string]$ToolVersion
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$options = @()
if ($CorpusCache) { $options += "-PcorpusCache=$((Resolve-Path -LiteralPath $CorpusCache).ProviderPath)" }
if ($ToolVersion) { $options += "-Pversion=$ToolVersion" }
$gradlew = Join-Path $root $(if ($env:OS -eq 'Windows_NT') { 'gradlew.bat' } else { 'gradlew' })
& $gradlew -p $root ':tools:samples' '--offline' @options
exit $LASTEXITCODE
