# Runs every NOVBIT test from the workspace root (Windows PowerShell).
# The 6 compatibility tests compat_08..compat_13 exchange a fixture file
# through environment variables, so they run in two ordered steps.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

$BuildProfile = "--release"
# Must not exist yet: compat_08 opens it with create_new.
$Fixture = Join-Path ([System.IO.Path]::GetTempPath()) ("novbit_compat_" + [guid]::NewGuid().ToString() + ".bin")
$Pkg = "novbit_quantum_privacy_experiment"
$Compat = @("compat_08_export_hybrid_fixture", "compat_09_import_hybrid_signature",
            "compat_10_import_key_identifier", "compat_11_import_classical_corruption",
            "compat_12_import_quantum_corruption", "compat_13_import_wrong_message")

function Run([string[]]$CargoArgs) {
    & cargo @CargoArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo $($CargoArgs -join ' ') failed" }
}

try {
    Write-Host "== 1/3 all workspace tests (compat 08-13 run in steps 2 and 3)"
    $skip = @(); foreach ($t in $Compat) { $skip += @("--skip", $t) }
    Run (@("test", "--locked", "--workspace", $BuildProfile, "--no-fail-fast", "--") + $skip)

    Write-Host "== 2/3 compat_08: export the hybrid fixture"
    $env:NOVBIT_COMPAT_OUTPUT = $Fixture
    Run @("test", "--locked", "-p", $Pkg, $BuildProfile, "--lib", "compatibility_r1b_r8::$($Compat[0])", "--", "--exact")
    Remove-Item Env:NOVBIT_COMPAT_OUTPUT

    Write-Host "== 3/3 compat_09..13: import the fixture"
    $env:NOVBIT_COMPAT_INPUT = $Fixture
    foreach ($t in $Compat[1..5]) {
        Run @("test", "--locked", "-p", $Pkg, $BuildProfile, "--lib", "compatibility_r1b_r8::$t", "--", "--exact")
    }
    Remove-Item Env:NOVBIT_COMPAT_INPUT
    Write-Host "ALL NOVBIT TESTS PASSED"
}
finally {
    Remove-Item -ErrorAction SilentlyContinue $Fixture
}
