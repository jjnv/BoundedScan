param(
  [string]$Model = "llama3.2:3b",
  [switch]$NoStart
)

$ErrorActionPreference = "Stop"

function New-Secret {
  param([int]$ByteCount = 32)

  $bytes = New-Object byte[] $ByteCount
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $rng.GetBytes($bytes)
  } finally {
    $rng.Dispose()
  }
  return [Convert]::ToBase64String($bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
}

function Set-EnvValue {
  param(
    [string]$Content,
    [string]$Name,
    [string]$Value
  )

  $pattern = "(?m)^$([regex]::Escape($Name))=.*$"
  if ($Content -notmatch $pattern) {
    throw "Missing $Name in .env.example"
  }
  return [regex]::Replace($Content, $pattern, "$Name=$Value")
}

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$exampleFile = Join-Path $repoRoot ".env.example"
$envFile = Join-Path $repoRoot ".env"
if (Test-Path -LiteralPath $envFile) {
  throw ".env already exists. Refusing to overwrite existing secrets."
}

$postgresPassword = New-Secret
$rabbitPassword = New-Secret
$adminPassword = New-Secret
$masterKey = New-Secret 48
$content = Get-Content -LiteralPath $exampleFile -Raw
$values = [ordered]@{
  "BOUNDEDSCAN_OLLAMA_BASE_URL" = "http://ollama:11434"
  "BOUNDEDSCAN_OLLAMA_MODEL" = $Model
  "BOUNDEDSCAN_DATABASE_URL" = "postgresql+psycopg://boundedscan:$postgresPassword@postgres:5432/boundedscan"
  "BOUNDEDSCAN_BROKER_URL" = "amqp://boundedscan:$rabbitPassword@rabbitmq:5672//"
  "BOUNDEDSCAN_BOOTSTRAP_ADMIN_PASSWORD" = $adminPassword
  "BOUNDEDSCAN_MASTER_KEY" = $masterKey
  "POSTGRES_PASSWORD" = $postgresPassword
  "RABBITMQ_DEFAULT_PASS" = $rabbitPassword
}
foreach ($entry in $values.GetEnumerator()) {
  $content = Set-EnvValue -Content $content -Name $entry.Key -Value $entry.Value
}
[System.IO.File]::WriteAllText($envFile, $content, [System.Text.UTF8Encoding]::new($false))
Write-Host "Created .env with unique local secrets."

if ($NoStart) {
  exit 0
}

Push-Location $repoRoot
try {
  & docker compose --profile ai up --build -d
  if ($LASTEXITCODE -ne 0) {
    throw "Docker Compose failed to start."
  }

  $deadline = (Get-Date).AddMinutes(15)
  while ((Get-Date) -lt $deadline) {
    $containerId = (& docker compose --profile ai ps -q ollama-init).Trim()
    if ($containerId) {
      $state = (& docker inspect --format '{{.State.Status}}:{{.State.ExitCode}}' $containerId).Trim()
      if ($state -eq "exited:0") {
        Write-Host "Ollama model $Model is ready."
        break
      }
      if ($state -like "exited:*") {
        throw "Ollama model initialization failed ($state). Check: docker compose logs ollama-init"
      }
    }
    Start-Sleep -Seconds 2
  }
  if ((Get-Date) -ge $deadline) {
    throw "Timed out waiting for Ollama model initialization. Check: docker compose logs ollama-init"
  }
  & docker compose --profile ai ps
} finally {
  Pop-Location
}
