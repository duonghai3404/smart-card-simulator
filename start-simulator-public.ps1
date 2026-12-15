param(
    [int]$Port = 8081,
    [string]$Token = "",
    [switch]$Quiet
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PomPath = Join-Path $RootDir "pom.xml"

if ([string]::IsNullOrWhiteSpace($Token)) {
    $Bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($Bytes)
    $Token = ([System.BitConverter]::ToString($Bytes) -replace "-", "").ToLowerInvariant()
}
$env:SIMULATOR_SERVICE_TOKEN = $Token
if (-not $Quiet) {
    Write-Host "SIMULATOR_SERVICE_TOKEN (phien hien tai): $Token" -ForegroundColor Yellow
}

# Tim mvn / mvn.cmd
$MvnCmd = (Get-Command mvn -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
if (-not $MvnCmd) {
    $WrapperRoot = Join-Path $env:USERPROFILE ".m2\wrapper\dists"
    if (Test-Path $WrapperRoot) {
        $MvnCmd = Get-ChildItem -Path $WrapperRoot -Filter "mvn.cmd" -Recurse -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty FullName -First 1
    }
}
if (-not $MvnCmd) {
    throw "Khong tim thay Maven (mvn / mvn.cmd). Vui long cai dat Maven hoac them vao PATH."
}

# Kiem tra cong dang dung
$PortInUse = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($PortInUse) {
    throw "Cong $Port dang duoc su dung boi PID $($PortInUse.OwningProcess). Hay truyen -Port khac (vd: -Port 8082)."
}

Write-Host "Dang build lai student-card-applet vao local Maven repo..." -ForegroundColor DarkCyan
& $MvnCmd -o -f $PomPath install -DskipTests -pl student-card-applet
if ($LASTEXITCODE -ne 0) {
    throw "Build student-card-applet that bai."
}

Write-Host "Dang khoi dong Simulator Service tai http://localhost:$Port (nhan Ctrl+C de dung)..." -ForegroundColor Cyan

& $MvnCmd -o -f $PomPath spring-boot:run -pl simulator-service "-Dspring-boot.run.arguments=--server.port=$Port"
