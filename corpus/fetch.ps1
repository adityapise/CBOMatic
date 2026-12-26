# Windows twin of fetch.sh: downloads the F-Droid corpus of corpus/fdroid.csv (DESIGN A.18) and checks every SHA-256.
# Cache: $env:CBOMATIC_CORPUS_CACHE, default ~/.cache/cbomatic-corpus. A cached file with the right hash is kept.
# Then: .\gradlew.bat :tools:corpusReport
$ErrorActionPreference = 'Stop'

$cache = if ($env:CBOMATIC_CORPUS_CACHE) { $env:CBOMATIC_CORPUS_CACHE } else { Join-Path (Join-Path $HOME '.cache') 'cbomatic-corpus' }
New-Item -ItemType Directory -Force $cache | Out-Null

function Test-Hash($file, $hash) { (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -eq $hash }

$count = 0
foreach ($app in Import-Csv -LiteralPath (Join-Path $PSScriptRoot 'fdroid.csv') -Encoding UTF8) {
    $name = "$($app.packageName)_$($app.versionCode).apk"
    $file = Join-Path $cache $name
    if ((Test-Path -LiteralPath $file) -and (Test-Hash $file $app.sha256)) {
        Write-Output "$($app.id): cached"
    } else {
        $part = "$file.part"
        curl.exe -fL --proto '=https' --output $part $app.url
        # F-Droid moves older versions from repo/ to archive/.
        if ($LASTEXITCODE -ne 0) { curl.exe -fL --proto '=https' --output $part "https://f-droid.org/archive/$name" }
        if ($LASTEXITCODE -ne 0) { throw "$($app.id): download failed" }
        if (-not (Test-Hash $part $app.sha256)) {
            Remove-Item -LiteralPath $part
            throw "$($app.id): SHA-256 differs from corpus/fdroid.csv"
        }
        Move-Item -Force -LiteralPath $part -Destination $file
        Write-Output "$($app.id): downloaded"
    }
    $count++
}
Write-Output "$count apps verified"
