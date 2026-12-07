# Safe Official MCP Registry publisher for io.github.srigenmedia/pqc-cbom-mcp
# Usage: $env:GH_PAT = "github_pat_..."; .\publish_mcp_registry.ps1
$ErrorActionPreference = "Stop"

$pat = if ($env:GH_PAT) { $env:GH_PAT.Trim() } elseif ($env:GITHUB_PAT) { $env:GITHUB_PAT.Trim() } elseif ($env:MCP_GITHUB_TOKEN) { $env:MCP_GITHUB_TOKEN.Trim() } else { "" }
if (-not $pat -or -not ($pat -match '^(ghp_|github_pat_)')) {
  Write-Error "Set `$env:GH_PAT to a GitHub Personal Access Token starting with 'ghp_' or 'github_pat_' (create at https://github.com/settings/personal-access-tokens/new with read-only public repo metadata) and re-run."
  exit 1
}

$pkgRoot = Split-Path -Parent $PSScriptRoot
$srvPath = Join-Path $pkgRoot "server.json"
$regToken = $null
try {
  $valResp = curl.exe -sS -w " HTTP:%{http_code}" -X POST "https://registry.modelcontextprotocol.io/v0.1/validate" -H "Content-Type: application/json" --data-binary "@$srvPath"
  if (-not (($valResp -join " ") -match '"valid":true')) {
    Write-Error ("Validation failed: " + ($valResp -join " "))
    exit 1
  }
  $authBody = (@{ github_token = $pat } | ConvertTo-Json -Compress)
  $authResp = Invoke-RestMethod -Uri "https://registry.modelcontextprotocol.io/v0.1/auth/github-at" -Method Post -ContentType "application/json" -Body $authBody -TimeoutSec 20
  $regToken = $authResp.registry_token
  $srvBytes = [System.IO.File]::ReadAllBytes($srvPath)
  $pubResp = Invoke-RestMethod -Uri "https://registry.modelcontextprotocol.io/v0.1/publish" -Method Post -Headers @{ Authorization = "Bearer $regToken"; "Content-Type" = "application/json" } -Body $srvBytes -TimeoutSec 20
  Write-Output ("PUBLISHED_OK name={0} version={1}" -f $pubResp.server.name, $pubResp.server.version)
} finally {
  $pat = $null
  $regToken = $null
  $env:GH_PAT = $null
}

$live = curl.exe -sS -w " HTTP:%{http_code}" "https://registry.modelcontextprotocol.io/v0.1/servers/io.github.srigenmedia%2Fpqc-cbom-mcp/versions/latest"
Write-Output ("LIVE_VERIFY=" + ($live -join " "))
