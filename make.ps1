#requires -Version 5.1
<#
.SYNOPSIS
  Windows PowerShell parity for the OSINT-SpiderFeet Makefile.
.DESCRIPTION
  Runs stack, test, lint, typecheck, and secret scan targets with identical behaviour to Makefile.
.EXAMPLE
  ./make.ps1 up
#>
param(
  [Parameter(Position = 0)]
  [string]$Target = "help"
)

$ErrorActionPreference = "Stop"
$env:UV_SYSTEM_CERTS = "true"
$compose = @("compose", "-f", "infra/docker-compose.yml", "--env-file", ".env", "--project-name", "sentinelforge")

function Invoke-Step {
  param([string]$Exe, [string[]]$ArgList)
  Write-Host "> $Exe $($ArgList -join ' ')" -ForegroundColor DarkGray
  & $Exe @ArgList
  if ($LASTEXITCODE -ne 0) { throw "command failed: $Exe $($ArgList -join ' ')" }
}

function Invoke-In {
  param([string]$Path, [string]$Exe, [string[]]$ArgList)
  Push-Location $Path
  try { Invoke-Step $Exe $ArgList } finally { Pop-Location }
}

$helpLines = @(
  "Available targets:"
  "  up           Boot the full stack (postgres, redis, minio, api, worker, web) and wait for health"
  "  down         Stop the stack"
  "  logs         Tail logs for every service"
  "  ps           Show service state"
  "  build        Rebuild images"
  "  migrate      Apply database migrations"
  "  seed         Load the synthetic seed corpus"
  "  test         Run every test suite (api, worker, shared, web)"
  "  test-api     Run api tests"
  "  test-worker  Run worker tests"
  "  test-shared  Run shared schema tests"
  "  test-web     Run web tests"
  "  lint         Lint python and typescript"
  "  typecheck    Typecheck python and typescript"
  "  fmt          Format python and typescript"
  "  secrets      Scan the working tree for committed secrets (gitleaks or Docker fallback)"
  "  clean        Stop the stack and delete volumes and build output"
  "  doctor       Check local prerequisites"
)

$targets = @{
  help           = { $helpLines | ForEach-Object { Write-Host $_ } }
  up             = { Invoke-Step "docker" ($compose + @("up", "-d", "--build", "--wait")) }
  down           = { Invoke-Step "docker" ($compose + @("down")) }
  logs           = { Invoke-Step "docker" ($compose + @("logs", "-f", "--tail=200")) }
  ps             = { Invoke-Step "docker" ($compose + @("ps")) }
  build          = { Invoke-Step "docker" ($compose + @("build")) }
  migrate        = { Invoke-Step "docker" ($compose + @("exec", "-T", "api", "alembic", "upgrade", "head")) }
  seed           = { Invoke-Step "docker" ($compose + @("exec", "-T", "api", "python", "-m", "sentinelforge_api.seed")) }
  "test-api"     = {
    $env:DISABLE_SQLALCHEMY_CEXT = "1"
    Invoke-In "apps/api" "uv" @("run", "--extra", "dev", "--no-binary-package", "sqlalchemy", "python", "-m", "pytest", "-q")
  }
  "test-worker"  = { Invoke-In "apps/worker" "uv" @("run", "--extra", "dev", "python", "-m", "pytest", "-q") }
  "test-shared"  = { Invoke-In "packages/shared" "uv" @("run", "--extra", "dev", "python", "-m", "pytest", "-q") }
  "test-web"     = { Invoke-Step "pnpm" @("--filter", "@sentinelforge/web", "test") }
  "lint-api"     = {
    Invoke-In "apps/api" "uv" @("run", "--extra", "dev", "ruff", "check", ".")
    Invoke-In "apps/worker" "uv" @("run", "--extra", "dev", "ruff", "check", ".")
    Invoke-In "packages/shared" "uv" @("run", "--extra", "dev", "ruff", "check", ".")
  }
  "lint-web"     = { Invoke-Step "pnpm" @("--filter", "@sentinelforge/web", "lint") }
  typecheck      = {
    $env:DISABLE_SQLALCHEMY_CEXT = "1"
    Invoke-In "apps/api" "uv" @("run", "--extra", "dev", "--no-binary-package", "mypy", "--no-binary-package", "sqlalchemy", "python", "-m", "mypy", "sentinelforge_api")
    Invoke-In "apps/worker" "uv" @("run", "--extra", "dev", "--no-binary-package", "mypy", "python", "-m", "mypy", "sentinelforge_worker")
    Invoke-In "packages/shared" "uv" @("run", "--extra", "dev", "--no-binary-package", "mypy", "python", "-m", "mypy", "sentinelforge_shared")
    Invoke-Step "pnpm" @("--filter", "@sentinelforge/web", "typecheck")
  }
  fmt            = {
    Invoke-In "apps/api" "uv" @("run", "--extra", "dev", "ruff", "format", ".")
    Invoke-In "apps/worker" "uv" @("run", "--extra", "dev", "ruff", "format", ".")
    Invoke-In "packages/shared" "uv" @("run", "--extra", "dev", "ruff", "format", ".")
    Invoke-Step "pnpm" @("--filter", "@sentinelforge/web", "format")
  }
  secrets        = {
    if (Get-Command gitleaks -ErrorAction SilentlyContinue) {
      Invoke-Step "gitleaks" @("detect", "--no-git", "--redact", "--source", ".", "--config", ".gitleaks.toml")
    } else {
      $repoPath = (Get-Location).Path
      # Scan from inside /repo with --source . so reported paths stay relative and the
      # anchored path allowlist in .gitleaks.toml (e.g. ^\.env$) matches as it does natively.
      Invoke-Step "docker" @("run", "--rm", "-v", "${repoPath}:/repo:ro", "-w", "/repo", "zricethezav/gitleaks:v8.30.1", "detect", "--no-git", "--redact", "--source", ".", "--config", ".gitleaks.toml")
    }
  }
  clean          = {
    Invoke-Step "docker" ($compose + @("down", "-v", "--remove-orphans"))
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue apps/web/.next, apps/web/node_modules, node_modules
  }
  doctor         = {
    Invoke-Step "docker" @("--version")
    Invoke-Step "docker" @("compose", "version")
    Invoke-Step "node" @("--version")
    Invoke-Step "pnpm" @("--version")
    Invoke-Step "uv" @("--version")
  }
}

$targets["test"] = { foreach ($t in "test-api", "test-worker", "test-shared", "test-web") { & $targets[$t] } }
$targets["lint"] = { foreach ($t in "lint-api", "lint-web") { & $targets[$t] } }

if (-not $targets.ContainsKey($Target)) {
  Write-Host "unknown target '$Target'. known: $($targets.Keys -join ', ')" -ForegroundColor Red
  exit 1
}
& $targets[$Target]
