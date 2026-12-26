# NFR-4 bench (DESIGN NFR-4, A.18; prompt T08). Scans every input of bench/reference.lock with the installDist CLI:
# -Runs times with CBOMATIC_HEAP=2g and once with the default heap (CBOMATIC_HEAP unset). Records wall time, peak memory
# (child JVM heap from scan.log; peak working set of the largest java process, sampled every 100 ms), phase times
# (summary.json durationsMs) and the per-unit work counters of scan.log, then scans the zoo (fixtures/bin) once for
# BUDGET_EXCEEDED. Writes bench/results/<date>[-<label>].md. Linux twin: bench/run-bench.sh.
#
#   pwsh bench/run-bench.ps1 [-Runs 5] [-CorpusCache <dir>] [-Label smoke] [-SkipBuild] [-SkipZoo] [-AsOf 2026-12-22]
#
# Corpus cache: -CorpusCache, else $env:CBOMATIC_CORPUS_CACHE, else ~/.cache/cbomatic-corpus (as corpus/fetch.ps1).
# Nothing here uses the network. Timing for the release is run by the owner on the reference machine (4 cores, 16 GB, SSD).
param(
    [int]$Runs = 5,
    [string]$CorpusCache = '',
    [string]$Label = '',
    [switch]$SkipBuild,
    [switch]$SkipZoo,
    [string]$AsOf = '2026-12-22'
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = Split-Path -Parent $PSScriptRoot
$onWindows = [System.Environment]::OSVersion.Platform -eq 'Win32NT'
if (-not $CorpusCache) {
    $CorpusCache = if ($env:CBOMATIC_CORPUS_CACHE) { $env:CBOMATIC_CORPUS_CACHE } else { Join-Path (Join-Path $HOME '.cache') 'cbomatic-corpus' }
}

# ---------- build ----------
if (-not $SkipBuild) {
    $gradlew = if ($onWindows) { Join-Path $repo 'gradlew.bat' } else { Join-Path $repo 'gradlew' }
    Push-Location $repo
    try { & $gradlew ':cli:installDist' ':tools:synthApk' '-q' } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw "gradle failed with exit $LASTEXITCODE" }
}
$launcher = Join-Path $repo ('cli/build/install/cbomatic/bin/' + $(if ($onWindows) { 'cbomatic.bat' } else { 'cbomatic' }))
if (-not (Test-Path $launcher)) { throw "no installed CLI at $launcher; run without -SkipBuild" }

# ---------- helpers ----------
function Get-Median([double[]]$v) {
    if ($v.Count -eq 0) { return [double]::NaN }
    $s = $v | Sort-Object
    $m = [int][math]::Floor($s.Count / 2)
    if ($s.Count % 2 -eq 1) { return [double]$s[$m] } else { return ([double]$s[$m - 1] + [double]$s[$m]) / 2 }
}
function Format-Num([double]$x, [int]$digits = 1) { if ([double]::IsNaN($x)) { 'n/a' } else { $x.ToString("F$digits", [Globalization.CultureInfo]::InvariantCulture) } }

# Runs one scan; returns a record with wall time, exit code, peak memory, phase times, work lines and budget hits.
function Invoke-Scan([string]$inputPath, [string]$outDir, [string]$heap) {
    if (Test-Path $outDir) { Remove-Item -Recurse -Force $outDir }
    New-Item -ItemType Directory -Force (Split-Path -Parent $outDir) | Out-Null
    if ($heap) { $env:CBOMATIC_HEAP = $heap } else { Remove-Item Env:CBOMATIC_HEAP -ErrorAction SilentlyContinue }
    $logDir = Split-Path -Parent $outDir
    $leaf = Split-Path -Leaf $outDir
    $t0 = Get-Date
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $launcher -NoNewWindow -PassThru `
        -ArgumentList @('scan', "`"$inputPath`"", '-o', "`"$outDir`"", '--as-of', $AsOf, '-q') `
        -RedirectStandardOutput (Join-Path $logDir "$leaf.stdout.txt") -RedirectStandardError (Join-Path $logDir "$leaf.stderr.txt")
    $null = $p.Handle # keeps the exit code readable after exit
    $peak = @{}
    while (-not $p.WaitForExit(100)) {
        foreach ($j in @(Get-Process -Name java -ErrorAction SilentlyContinue)) {
            try {
                if ($j.StartTime -ge $t0.AddSeconds(-1)) {
                    $v = [long]$j.PeakWorkingSet64
                    if (-not $peak.ContainsKey($j.Id) -or $peak[$j.Id] -lt $v) { $peak[$j.Id] = $v }
                }
            } catch { }
        }
    }
    $p.WaitForExit()
    $sw.Stop()
    if ($heap) { Remove-Item Env:CBOMATIC_HEAP -ErrorAction SilentlyContinue }
    $rss = if ($peak.Count -gt 0) { ($peak.Values | Measure-Object -Maximum).Maximum / 1MB } else { [double]::NaN }
    $r = [ordered]@{
        Seconds = $sw.Elapsed.TotalSeconds; Exit = $p.ExitCode; HeapPeakMiB = [double]::NaN; RssMiB = $rss
        Ingest = [double]::NaN; Analyzers = [double]::NaN; Writers = [double]::NaN
        Budgets = @{}; Work = @(); BudgetHits = @()
    }
    $log = Join-Path $outDir 'internal/scan.log'
    if (Test-Path $log) {
        foreach ($line in Get-Content -LiteralPath $log -Encoding UTF8) {
            if ($line -match '^memory: heap peak (\d+) MiB') { $r.HeapPeakMiB = [double]$Matches[1] }
            elseif ($line -match '^budgets (.*)$') {
                foreach ($kv in $Matches[1].Split(' ')) { $k, $v = $kv.Split('='); $r.Budgets[$k] = [long]$v }
            }
            elseif ($line -match '^work (\S+) (\S+) (.*?) unit=(.*)$') {
                $w = [ordered]@{ Analyzer = $Matches[1]; Status = $Matches[2]; Unit = $Matches[4]; Counters = [ordered]@{} }
                foreach ($kv in $Matches[3].Split(' ')) { $k, $v = $kv.Split('='); $w.Counters[$k] = [long]$v }
                $r.Work += [pscustomobject]$w
            }
        }
    }
    $summary = Join-Path $outDir 'internal/summary.json'
    if (Test-Path $summary) {
        $j = Get-Content -LiteralPath $summary -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($j.PSObject.Properties.Name -contains 'durationsMs') {
            $r.Ingest = [double]$j.durationsMs.ingest; $r.Analyzers = [double]$j.durationsMs.analyzers; $r.Writers = [double]$j.durationsMs.writers
        }
        foreach ($d in @($j.diagnostics)) {
            if ($d -and $d.status -eq 'BUDGET_EXCEEDED') { $r.BudgetHits += "$($d.analyzer) $($d.code) [$(@($d.affectedFiles) -join ', ')]" }
        }
    }
    return [pscustomobject]$r
}

# ---------- machine ----------
function Get-Machine {
    $m = [ordered]@{}
    if ($onWindows) {
        $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
        $cs = Get-CimInstance Win32_ComputerSystem
        $os = Get-CimInstance Win32_OperatingSystem
        $m['CPU'] = $cpu.Name.Trim()
        $m['Cores'] = "$($cpu.NumberOfCores) physical, $($cpu.NumberOfLogicalProcessors) logical"
        $m['RAM'] = "$(Format-Num ($cs.TotalPhysicalMemory / 1GB)) GiB"
        $m['OS'] = "$($os.Caption) $($os.Version)"
        try {
            $letter = (Get-Item $repo).PSDrive.Name
            $disk = Get-PhysicalDisk | Where-Object DeviceId -eq "$((Get-Partition -DriveLetter $letter).DiskNumber)"
            $m['Disk'] = "$($disk.MediaType) $($disk.BusType) ($($disk.FriendlyName)), drive ${letter}:"
        } catch { $m['Disk'] = 'unknown' }
    } else {
        # On Linux prefer bench/run-bench.sh, which also reports the disk type.
        $cpuLine = Get-Content /proc/cpuinfo | Where-Object { $_ -like 'model name*' } | Select-Object -First 1
        $m['CPU'] = if ($cpuLine) { $cpuLine.Split(':', 2)[1].Trim() } else { 'unknown' }
        $m['Cores'] = "$([Environment]::ProcessorCount) logical"
        $memLine = Get-Content /proc/meminfo | Where-Object { $_ -like 'MemTotal*' } | Select-Object -First 1
        $m['RAM'] = "$(Format-Num ([double](($memLine -split '\s+')[1]) / 1MB)) GiB"
        $m['OS'] = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
        $m['Disk'] = 'not detected by run-bench.ps1 on Linux (use run-bench.sh)'
    }
    $java = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin/java' } else { 'java' }
    $ver = (& $java -version 2>&1 | ForEach-Object { "$_" }) | Where-Object { $_ -match 'version|Runtime' }
    $m['JDK'] = ($ver -join '; ')
    $m['Child heap default'] = '2g (CBOMATIC_HEAP unset); parent -Xmx512m'
    $m['Jobs'] = "default min(cores, 4) = $([math]::Min([Environment]::ProcessorCount, 4))"
    return $m
}

# ---------- inputs ----------
$lock = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'reference.lock') -Encoding UTF8 | Where-Object { $_.Trim() -and -not $_.StartsWith('#') }
$inputs = foreach ($line in $lock) {
    $sha, $size, $rel = $line.Trim() -split '\s+'
    $path = if ($rel.StartsWith('bench/')) { Join-Path $repo $rel } else { Join-Path $CorpusCache ($rel.Substring($rel.IndexOf('/') + 1)) }
    $state = if (-not (Test-Path -LiteralPath $path)) { 'missing' } elseif ((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant() -ne $sha) { 'SHA-256 differs' } else { 'ok' }
    [pscustomobject]@{ Name = Split-Path -Leaf $rel; Rel = $rel; Sha = $sha; Size = [long]$size; Path = $path; State = $state }
}

# ---------- runs ----------
$work = Join-Path $repo 'build/bench'
$rows = @()
foreach ($in in $inputs) {
    if ($in.State -ne 'ok') { Write-Host "skip $($in.Rel): $($in.State)"; continue }
    $base = [IO.Path]::GetFileNameWithoutExtension($in.Name)
    $plan = @(1..$Runs | ForEach-Object { @{ Heap = '2g'; Tag = "2g-$_" } })
    $plan += @{ Heap = ''; Tag = 'default-1' }
    foreach ($run in $plan) {
        Write-Host "scan $($in.Name) heap=$(if ($run.Heap) { $run.Heap } else { 'default' }) ($($run.Tag))"
        $r = Invoke-Scan $in.Path (Join-Path $work "$base/$($run.Tag)") $run.Heap
        Write-Host ("  {0:F1} s, exit {1}, heap peak {2} MiB" -f $r.Seconds, $r.Exit, $r.HeapPeakMiB)
        $rows += [pscustomobject]@{ Input = $in.Name; Heap = $(if ($run.Heap) { '2g' } else { 'default' }); Tag = $run.Tag; R = $r }
    }
}
$zoo = @()
if (-not $SkipZoo) {
    foreach ($f in Get-ChildItem (Join-Path $repo 'fixtures/bin') -File | Where-Object { $_.Extension -in '.apk', '.aab' } | Sort-Object Name) {
        Write-Host "zoo $($f.Name)"
        $zoo += [pscustomobject]@{ Name = $f.Name; R = (Invoke-Scan $f.FullName (Join-Path $work "zoo/$($f.BaseName)") '2g') }
    }
}

# ---------- report ----------
function Get-WorkTable($label, $r) {
    $out = @()
    foreach ($g in $r.Work | Group-Object Analyzer | Sort-Object Name) {
        foreach ($k in $r.Budgets.Keys | Sort-Object) {
            $top = $g.Group | Sort-Object { $_.Counters[$k] } -Descending | Select-Object -First 1
            $max = [long]$top.Counters[$k]
            if ($max -eq 0) { continue }
            $pct = 100.0 * $max / $r.Budgets[$k]
            $out += "| $label | $($g.Name) | $($g.Count) | $k | $max | $($r.Budgets[$k]) | $(Format-Num $pct 2) % | $($top.Unit) |"
        }
        $bad = @($g.Group | Where-Object Status -ne 'OK')
        if ($bad.Count -gt 0) { $out += "| $label | $($g.Name) | $($g.Count) | (units not OK) | $($bad.Count) | | | $((($bad | ForEach-Object { "$($_.Status) $($_.Unit)" }) -join '; ')) |" }
    }
    return $out
}

$date = Get-Date -Format 'yyyy-MM-dd'
$name = if ($Label) { "$date-$Label" } else { $date }
$resultsDir = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force $resultsDir | Out-Null
$file = Join-Path $resultsDir "$name.md"
$n = 2
while (Test-Path $file) { $file = Join-Path $resultsDir "$name-$n.md"; $n++ }
$machine = Get-Machine
$md = [System.Collections.Generic.List[string]]::new()
$md.Add("# NFR-4 bench $date$(if ($Label) { " ($Label)" })")
$md.Add('')
$md.Add("Written by ``bench/run-bench.ps1`` (runs per input: $Runs with ``CBOMATIC_HEAP=2g``, 1 with the default heap; ``--as-of $AsOf``; default ``--jobs``). Target (DESIGN NFR-4): each reference input < 60 s with a 2 GB child heap on the reference machine (4 cores, 16 GB RAM, SSD). Wall time is the whole CLI process (parent JVM start, input hash, child, all outputs).")
$md.Add('')
$md.Add('<!-- nfr4-summary -->')
$md.Add("Machine: $($machine['CPU']); $($machine['Cores']); $($machine['RAM']) RAM; disk $($machine['Disk']); $($machine['OS']); $($machine['JDK']).")
$md.Add('')
$md.Add('| Input | Heap | Runs | Median s | Max s | Exit codes | Child heap peak MiB (max) | Peak working set MiB (max) | < 60 s |')
$md.Add('|---|---|---|---|---|---|---|---|---|')
foreach ($g in $rows | Group-Object { "$($_.Input)|$($_.Heap)" }) {
    $rs = $g.Group | ForEach-Object { $_.R }
    $secs = [double[]]@($rs | ForEach-Object { $_.Seconds })
    $max = ($secs | Measure-Object -Maximum).Maximum
    $exits = (($rs | ForEach-Object { $_.Exit }) | Sort-Object -Unique) -join ','
    $heapMax = ($rs | ForEach-Object { $_.HeapPeakMiB } | Measure-Object -Maximum).Maximum
    $rssMax = ($rs | ForEach-Object { $_.RssMiB } | Measure-Object -Maximum).Maximum
    $md.Add("| $($g.Group[0].Input) | $($g.Group[0].Heap) | $($secs.Count) | $(Format-Num (Get-Median $secs)) | $(Format-Num $max) | $exits | $(Format-Num $heapMax 0) | $(Format-Num $rssMax 0) | $(if ($max -lt 60) { 'yes' } else { 'NO' }) |")
}
$md.Add('<!-- /nfr4-summary -->')
$md.Add('')
$md.Add('## Machine')
$md.Add('')
$md.Add('| Item | Value |')
$md.Add('|---|---|')
foreach ($k in $machine.Keys) { $md.Add("| $k | $($machine[$k]) |") }
$md.Add('')
$md.Add('## Inputs (bench/reference.lock)')
$md.Add('')
$md.Add('| Input | Bytes | SHA-256 | State |')
$md.Add('|---|---|---|---|')
foreach ($in in $inputs) { $md.Add("| $($in.Rel) | $($in.Size) | $($in.Sha) | $($in.State) |") }
$md.Add('')
$md.Add('## Phase times (median ms, from summary.json durationsMs)')
$md.Add('')
$md.Add('| Input | Heap | Ingest | Analyzers | Writers |')
$md.Add('|---|---|---|---|---|')
foreach ($g in $rows | Group-Object { "$($_.Input)|$($_.Heap)" }) {
    $rs = $g.Group | ForEach-Object { $_.R }
    $md.Add("| $($g.Group[0].Input) | $($g.Group[0].Heap) | $(Format-Num (Get-Median ([double[]]@($rs | ForEach-Object { $_.Ingest }))) 0) | $(Format-Num (Get-Median ([double[]]@($rs | ForEach-Object { $_.Analyzers }))) 0) | $(Format-Num (Get-Median ([double[]]@($rs | ForEach-Object { $_.Writers }))) 0) |")
}
$md.Add('')
$md.Add('## Work counters per unit (scan.log, first 2g run)')
$md.Add('')
$md.Add('Largest count of one unit per analyzer and counter, against the per-unit budget (A.5). Counters that stay 0 are left out.')
$md.Add('')
$md.Add('| Input | Analyzer | Units | Counter | Max per unit | Budget | Share of budget | Unit |')
$md.Add('|---|---|---|---|---|---|---|---|')
foreach ($in in $inputs) {
    $first = $rows | Where-Object { $_.Input -eq $in.Name -and $_.Heap -eq '2g' } | Select-Object -First 1
    if ($first) { Get-WorkTable $in.Name $first.R | ForEach-Object { $md.Add($_) } }
}
foreach ($z in $zoo) { Get-WorkTable "zoo: $($z.Name)" $z.R | ForEach-Object { $md.Add($_) } }
$md.Add('')
$md.Add('Same work counters in every run of an input (budgets count work, not time):')
$md.Add('')
foreach ($g in $rows | Group-Object Input) {
    $sigs = $g.Group | ForEach-Object { ($_.R.Work | ForEach-Object { "$($_.Analyzer) $($_.Status) $(($_.Counters.Values) -join ',') $($_.Unit)" }) -join "`n" } | Sort-Object -Unique
    $md.Add("- $($g.Name): $(if (@($sigs).Count -eq 1) { 'yes' } else { "NO ($(@($sigs).Count) different sets)" })")
}
$md.Add('')
$md.Add('## BUDGET_EXCEEDED (summary.json diagnostics)')
$md.Add('')
$any = $false
foreach ($g in $rows | Group-Object Input) {
    $hits = $g.Group | ForEach-Object { $_.R.BudgetHits } | Sort-Object -Unique
    if ($hits) { $any = $true; foreach ($h in $hits) { $md.Add("- $($g.Name): $h") } }
}
foreach ($z in $zoo) { foreach ($h in $z.R.BudgetHits) { $any = $true; $md.Add("- zoo $($z.Name): $h") } }
if (-not $any) { $md.Add("- none on the reference inputs$(if (-not $SkipZoo) { ' and the zoo' } else { ' (zoo skipped)' })") }
$md.Add('')
if ($zoo.Count -gt 0) {
    $md.Add('## Zoo (fixtures/bin, one 2g run each)')
    $md.Add('')
    $md.Add('| Fixture | Seconds | Exit | Child heap peak MiB |')
    $md.Add('|---|---|---|---|')
    foreach ($z in $zoo) { $md.Add("| $($z.Name) | $(Format-Num $z.R.Seconds) | $($z.R.Exit) | $(Format-Num $z.R.HeapPeakMiB 0) |") }
    $md.Add('')
}
$md.Add('## All runs')
$md.Add('')
$md.Add('| Input | Run | Seconds | Exit | Child heap peak MiB | Peak working set MiB |')
$md.Add('|---|---|---|---|---|---|')
foreach ($row in $rows) { $md.Add("| $($row.Input) | $($row.Tag) | $(Format-Num $row.R.Seconds) | $($row.R.Exit) | $(Format-Num $row.R.HeapPeakMiB 0) | $(Format-Num $row.R.RssMiB 0) |") }
$md.Add('')
$md.Add('Child heap peak: sum of the peak use of the JVM heap pools, logged by the child after the writers (an upper bound). Peak working set: the largest PeakWorkingSet64 of the java processes of the run, sampled every 100 ms (the last 100 ms before exit can be missed).')
[System.IO.File]::WriteAllText($file, (($md -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))
Write-Host "wrote $file"
