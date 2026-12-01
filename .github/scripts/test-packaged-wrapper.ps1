#Requires -Version 5.1
param(
    [Parameter(Mandatory)][string] $Package,
    [Parameter(Mandatory)][string] $ScratchDir
)
$ErrorActionPreference = 'Stop'
$packagePath = (Resolve-Path -LiteralPath $Package).ProviderPath
$fixtures = Join-Path $PSScriptRoot '..\fixtures'
$reportA = Join-Path $fixtures 'loopback-a.json'
$reportB = Join-Path $fixtures 'loopback-b.json'
$fixtureBuild = (Get-Content -Raw -LiteralPath $reportA | ConvertFrom-Json).evidence.tester_version
$packageBuild = (Get-Content -Raw -LiteralPath (Join-Path $packagePath 'QUALIFIED-BUILD.txt')).Trim()
if ($fixtureBuild -eq $packageBuild) { throw 'The loopback fixture must have a distinct test build.' }

# Exercise the shipped files with a synthetic manifest in a fresh test directory.
$scratch = New-Item -ItemType Directory -Path $ScratchDir
$sessionDir = New-Item -ItemType Directory -Path (Join-Path $scratch.FullName 'session [loopback]')
$processDir = New-Item -ItemType Directory -Path (Join-Path $scratch.FullName 'process')
foreach ($file in 'Verify-KonoNexusEvidence.ps1', 'kononexus_probe.exe') {
    Copy-Item -LiteralPath (Join-Path $packagePath $file) -Destination $scratch.FullName
}
$wrapper = Join-Path $scratch.FullName 'Verify-KonoNexusEvidence.ps1'
$manifest = Join-Path $scratch.FullName 'QUALIFIED-BUILD.txt'
Set-Content -LiteralPath $manifest -Value $fixtureBuild -Encoding ASCII

$originalProcessDir = [Environment]::CurrentDirectory
Push-Location -LiteralPath $sessionDir.FullName
try {
    [Environment]::CurrentDirectory = $processDir.FullName
    $pairArgs = @{ ReportA = $reportA; ReportB = $reportB; Scenario = 'same_lan'; NetworkLabel = 'synthetic loopback'; PairOutput = '.\pair.json' }
    $matrixArgs = @{ PairFiles = '.\pair.json'; MatrixOutput = '.\matrix.json' }
    $pair = @(& $wrapper @pairArgs)
    if ($LASTEXITCODE -ne 0 -or $pair -notcontains 'PAIR_VALID=1' -or $pair -notcontains 'MATRIX_ROW_ELIGIBLE=0') {
        throw "Expected a valid local-only pair: $pair"
    }
    $matrix = @(& $wrapper @matrixArgs)
    if ($LASTEXITCODE -ne 0 -or $matrix -notcontains 'MATRIX_VALID=1' -or $matrix -notcontains 'MANUAL_REVIEW_READY=0') {
        throw "Expected a valid incomplete matrix: $matrix"
    }

    # Trailing whitespace keeps both JSON documents valid and detects a rewrite with identical inputs.
    Set-Content -LiteralPath $manifest -Value $packageBuild -Encoding ASCII
    foreach ($entry in @($pairArgs, $matrixArgs)) {
        $relativePath = if ($entry.PairOutput) { $entry.PairOutput } else { $entry.MatrixOutput }
        $path = Join-Path $sessionDir.FullName $relativePath
        Add-Content -LiteralPath $path -Value ' ' -Encoding ASCII
        $before = (Get-FileHash -LiteralPath $path).Hash
        & $wrapper @entry
        if ($LASTEXITCODE -ne 1) { throw "Expected build mismatch for $path (exit $LASTEXITCODE)." }
        if ((Get-FileHash -LiteralPath $path).Hash -ne $before) { throw "Build mismatch replaced $path." }
    }
    if (Get-ChildItem -LiteralPath $processDir.FullName) { throw 'Files written outside the PowerShell location.' }
} finally {
    [Environment]::CurrentDirectory = $originalProcessDir
    Pop-Location
}
Write-Host 'Verified relative pair and matrix outputs and preservation on build mismatch.'
exit 0
