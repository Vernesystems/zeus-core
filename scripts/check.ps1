# Runs the Rust checks in the order CI does. One cargo command at a time: this machine class is small.
# On Windows without the MSVC build tools set RUSTUP_TOOLCHAIN to a GNU toolchain first (see CONTRIBUTING.md).
$ErrorActionPreference = 'Stop'
if (-not $env:CARGO_BUILD_JOBS) { $env:CARGO_BUILD_JOBS = '3' }
Set-Location (Join-Path $PSScriptRoot '..')

# $ErrorActionPreference does not apply to native programs in Windows PowerShell 5.1, so every
# step checks the exit code itself and stops the script with it, like `set -e` in check.sh.
function Invoke-Step {
    param([Parameter(Mandatory)][scriptblock] $Command)
    & $Command
    if ($LASTEXITCODE -ne 0) {
        Write-Host "check.ps1: failed with exit code ${LASTEXITCODE}: $Command"
        exit $LASTEXITCODE
    }
}

Invoke-Step { cargo fmt --all --check }
Invoke-Step { cargo clippy --workspace --all-targets --all-features --locked -- -D warnings }
Invoke-Step { cargo test --workspace --all-features --locked }
Invoke-Step { cargo run -p zeus-types --example gen_schemas --locked }
Invoke-Step { git diff --exit-code -- schemas }
if (Get-Command cargo-deny -ErrorAction SilentlyContinue) { Invoke-Step { cargo deny check } }
