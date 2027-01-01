<#
Runs every PowerShell block of README.md, in order, in pwsh and in Windows PowerShell 5.1 (DESIGN A.17 step 3).

  pwsh ci/readme-examples.ps1 [-Zip <cbomatic-...-windows-x64.zip>] [-Readme <file>] [-Work <folder>]

Without -Zip it takes the newest Windows zip in release-zip/ or cli/build/distributions/
(.\gradlew.bat :cli:distZipWindows makes one).

Sandbox: the blocks run in child processes whose LOCALAPPDATA, TEMP and working folder are below -Work (default:
build/readme-examples). The one line that writes the user PATH is compared with its expected text and replaced; it never
runs. Any other command that could reach the user profile or the registry stops the script before a block has run. At the
end the script checks that the real user PATH and %LOCALAPPDATA%\Programs are as before.
#>
param(
    [string]$Zip,
    [string]$Readme,
    [string]$Work
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Readme) { $Readme = Join-Path $root 'README.md' }
if (-not $Work) { $Work = Join-Path $root 'build/readme-examples' }
if (-not $Zip) {
    $newest = @('release-zip', 'cli/build/distributions') | ForEach-Object { Join-Path $root $_ } |
        Where-Object { Test-Path $_ } | ForEach-Object { Get-ChildItem $_ -Filter 'cbomatic-*-windows-x64.zip' } |
        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    if (-not $newest) { throw 'No Windows zip found. Build it with .\gradlew.bat :cli:distZipWindows, or pass -Zip.' }
    $Zip = $newest.FullName
}
$Zip = (Resolve-Path $Zip).ProviderPath
$zipName = Split-Path -Leaf $Zip
if ($zipName -notmatch '^cbomatic-(?<v>.+)-windows-x64\.zip$') { throw "Not a Windows release zip: $zipName" }
$version = $Matches['v']
$app = Join-Path $root 'fixtures/bin/demo-bank-r8-universal.apk'
$library = Join-Path $root 'fixtures/demo-sdk/demo-sdk.aar'

# ---- the blocks of the README ----------------------------------------------------------------------------------------

$versionLine = "`$version = '0.2.0'"
$pathLine = "[Environment]::SetEnvironmentVariable('Path', `"`$userPath;`$bin`", 'User')"
$pathStandIn = "`$env:README_USER_PATH = `"`$userPath;`$bin`""

$blocks = New-Object System.Collections.ArrayList
$current = $null
foreach ($line in [IO.File]::ReadAllLines($Readme)) {
    if ($null -eq $current) {
        if ($line -match '^```powershell\s*$') { $current = @() }
        elseif ($line -match '^\s*(```|~~~)\s*(powershell|pwsh|ps1)') { throw "README: a PowerShell block must start with ``````powershell at the start of the line: $line" }
    }
    elseif ($line -match '^```\s*$') { [void]$blocks.Add($current); $current = $null }
    else { $current += $line }
}
if ($null -ne $current) { throw 'README: the last PowerShell block has no end' }
if ($blocks.Count -eq 0) { throw 'README: no PowerShell block found' }

# The README names the version of the coming release; the zip under test can be a development build.
$all = @($blocks | ForEach-Object { $_ })
if (@($all | Where-Object { $_ -ceq $versionLine }).Count -ne 1) { throw "README: expected exactly one line: $versionLine" }
if (@($all | Where-Object { $_ -ceq $pathLine }).Count -ne 1) { throw "README: expected exactly one line: $pathLine" }

$forbidden = 'SetEnvironmentVariable|\bsetx\b|HKCU|HKLM|HKEY_|Registry|ItemProperty|\breg(\.exe)?\s|USERPROFILE|HOMEPATH|\$HOME\b|~[\\/]|' +
    'GetFolderPath|env:APPDATA|[A-Za-z]:\\|\.\.[\\/]|Start-Process|Invoke-Expression|\biex\b|Remove-Item|-Verb\b|Invoke-WebRequest|\bcurl\b|\bwinget\b'
$scripts = @()
foreach ($block in $blocks) {
    $lines = @($block | ForEach-Object {
        if ($_ -ceq $versionLine) { "`$version = '$version'" }
        elseif ($_ -ceq $pathLine) { $pathStandIn }
        else { $_ }
    })
    $bad = @($lines | Where-Object { $_ -match $forbidden })
    if ($bad.Count -gt 0) { throw "README: this line may not run in the sandbox: $($bad[0])" }
    $scripts += ($lines -join "`r`n")
}

# ---- the sandbox -----------------------------------------------------------------------------------------------------

$marker = '.cbomatic-readme-examples'
if (Test-Path $Work) {
    # Only a folder that this script made is deleted.
    if (-not (Test-Path (Join-Path $Work $marker))) { throw "The work folder exists and is not from this script: $Work" }
    Remove-Item -Recurse -Force $Work
}
$Work = (New-Item -ItemType Directory -Force $Work).FullName
Set-Content -Path (Join-Path $Work $marker) -Value 'Made by ci/readme-examples.ps1; deleted on its next run.'

function Get-RealState {
    # What the README would change on a real machine.
    $programs = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs'
    $state = @('PATH=' + [Environment]::GetEnvironmentVariable('Path', 'User'))
    if (Test-Path $programs) { $state += @(Get-ChildItem -Force $programs | Sort-Object Name | ForEach-Object { 'Programs/' + $_.Name }) }
    $installed = Join-Path $programs 'cbomatic'
    if (Test-Path $installed) { $state += 'cbomatic=' + (Get-Item $installed).LastWriteTimeUtc.Ticks }
    $state -join "`n"
}

function Invoke-Sandboxed([string]$Shell, [string]$Script, [string]$Base) {
    $utf8Bom = New-Object System.Text.UTF8Encoding($true) # Windows PowerShell reads a file without a BOM as ANSI
    $file = Join-Path $Base 'run.ps1'
    [IO.File]::WriteAllText($file, $Script, $utf8Bom)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = (Get-Command $Shell -CommandType Application | Select-Object -First 1).Source
    $info.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$file`""
    $info.WorkingDirectory = Join-Path $Base 'download'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    # A machine without Java; and no PSModulePath, because the one of pwsh hides the modules of Windows PowerShell.
    foreach ($name in @($info.EnvironmentVariables.Keys)) {
        if ($name -match '^(JAVA|JDK|_JAVA|CLASSPATH|CBOMATIC|PSModulePath)') { $info.EnvironmentVariables.Remove($name) }
    }
    $info.EnvironmentVariables['LOCALAPPDATA'] = Join-Path $Base 'LocalAppData'
    $info.EnvironmentVariables['TEMP'] = Join-Path $Base 'temp'
    $info.EnvironmentVariables['TMP'] = Join-Path $Base 'temp'
    $process = [System.Diagnostics.Process]::Start($info)
    $out = $process.StandardOutput.ReadToEndAsync()
    $err = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(600000)) { $process.Kill(); throw "${Shell}: the README examples did not finish in 10 minutes" }
    $process.WaitForExit()
    [pscustomobject]@{ Code = $process.ExitCode; Out = $out.Result; Err = $err.Result }
}

function Assert-That([bool]$Condition, [string]$Message, $Run) {
    if (-not $Condition) { throw "$Message`n--- stdout`n$($Run.Out)`n--- stderr`n$($Run.Err)" }
}

function Test-Readme([string]$Shell) {
    $base = Join-Path $Work $Shell
    $download = Join-Path $base 'download'
    foreach ($folder in 'download', 'LocalAppData', 'temp', 'tampered') { [void](New-Item -ItemType Directory -Force (Join-Path $base $folder)) }
    $local = Join-Path $base 'LocalAppData'

    # The download folder of a user: the zip with the mark of the web, the checksum file of the release, an app and a library.
    $copy = Join-Path $download $zipName
    Copy-Item $Zip $copy
    Set-Content -Path $copy -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
    $hash = (Get-FileHash -Algorithm SHA256 $Zip).Hash.ToLowerInvariant()
    $other = '0' * 64
    $sums = "$other  cbomatic-$version-jvm.zip`n$other  cbomatic-$version-linux-x64.zip`n$hash  $zipName`n"
    [IO.File]::WriteAllText((Join-Path $download 'SHA256SUMS.txt'), $sums)
    Copy-Item $app (Join-Path $download 'app-release.apk')
    Copy-Item $library (Join-Path $download 'paykit-4.2.0.aar')

    $text = "`$ErrorActionPreference = 'Stop'`r`n`$ProgressPreference = 'SilentlyContinue'`r`n"
    for ($i = 0; $i -lt $scripts.Count; $i++) {
        $text += "'::block $($i + 1)'`r`n`$global:LASTEXITCODE = 0`r`n$($scripts[$i])`r`n`"::exit `$LASTEXITCODE`"`r`n"
    }
    $text += "`"::command `$((Get-Command cbomatic).Source)`"`r`n"
    $text += "`"::path `$(`$env:README_USER_PATH -ceq ([Environment]::GetEnvironmentVariable('Path', 'User') + ';' + `$env:LOCALAPPDATA + '\Programs\cbomatic\bin'))`"`r`n"
    $text += "'::end'`r`n"
    $run = Invoke-Sandboxed $Shell $text $base

    $lines = @($run.Out -split "`r?`n" | Where-Object { $_ -ne '' })
    Assert-That ($run.Code -eq 0 -and $lines[-1] -eq '::end') "${Shell}: a README example failed" $run
    $exits = @($lines | Where-Object { $_ -match '^::exit ' } | ForEach-Object { [int]$_.Substring(7) })
    Assert-That ($exits.Count -eq $scripts.Count) "${Shell}: not every block ran" $run
    for ($i = 0; $i -lt $scripts.Count; $i++) {
        # The demo app has CRITICAL findings and enough coverage.
        $expected = if ($scripts[$i] -match '--fail-on high') { 1 } else { 0 }
        Assert-That ($exits[$i] -eq $expected) "${Shell}: block $($i + 1) ended with exit code $($exits[$i]), not $expected" $run
    }
    Assert-That ($lines[[array]::IndexOf($lines, '::exit 0') - 1] -eq 'True') "${Shell}: the checksum block does not print True" $run
    Assert-That ($lines -contains "CBOMatic $version") "${Shell}: 'cbomatic version' does not print the version" $run
    Assert-That ($lines -contains "::command $local\Programs\cbomatic\bin\cbomatic.bat") "${Shell}: another cbomatic ran" $run
    Assert-That ($lines -contains '::path True') "${Shell}: the user PATH would get a wrong value" $run
    $scans = @($all | Where-Object { $_ -match '^cbomatic scan ' }).Count
    $results = @(Get-ChildItem -Recurse (Join-Path $download 'cbomatic-out') -Filter 'READ-ME-FIRST.txt').Count
    Assert-That ($scans -gt 0 -and $results -eq $scans) "${Shell}: $scans scans, but $results result folders" $run
    Assert-That (-not (Get-Item $copy -Stream Zone.Identifier -ErrorAction SilentlyContinue)) "${Shell}: the zip is still marked as downloaded" $run

    # The checksum block must also notice a wrong file.
    $check = "Set-Location '" + (Join-Path $base 'tampered').Replace("'", "''") + "'`r`n" + $scripts[0]
    [IO.File]::WriteAllText((Join-Path $base "tampered/$zipName"), 'not the release')
    [IO.File]::WriteAllText((Join-Path $base 'tampered/SHA256SUMS.txt'), $sums)
    $wrong = Invoke-Sandboxed $Shell $check $base
    Assert-That ($wrong.Code -eq 0 -and $wrong.Out.Trim() -eq 'False') "${Shell}: the checksum block accepts a changed file" $wrong

    "${Shell}: $($scripts.Count) README blocks ran, $scans scans, $zipName"
}

$before = Get-RealState
try {
    foreach ($shell in 'pwsh', 'powershell') { Test-Readme $shell }
}
finally {
    if ((Get-RealState) -cne $before) { throw 'The real user PATH or %LOCALAPPDATA%\Programs has changed. Check them.' }
}
'The real user PATH and %LOCALAPPDATA%\Programs are unchanged.'
