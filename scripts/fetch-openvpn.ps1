# Builds sidecar\openvpn-bundle.tar.gz for Windows: openvpn.exe + its DLLs + tapctl.exe + drivers\ from the official
# OpenVPN MSI (unpacked with msiexec /a, nothing is installed on this PC).
# Usage: fetch-openvpn.ps1 <output.tar.gz>
param([Parameter(Mandatory = $true)][string]$Out)
$ErrorActionPreference = 'Stop'
$ver = '2.6.12-I001'
$url = "https://swupdate.openvpn.org/community/releases/OpenVPN-$ver-amd64.msi"
$w = Join-Path ([IO.Path]::GetTempPath()) ("xvpn-ovpn-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $w | Out-Null
try {
  $msi = Join-Path $w 'ovpn.msi'
  Invoke-WebRequest -Uri $url -OutFile $msi -UseBasicParsing
  $x = Join-Path $w 'x'
  $p = Start-Process msiexec.exe -ArgumentList @('/a', $msi, '/qn', "TARGETDIR=$x") -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "msiexec exited with $($p.ExitCode)" }
  $exe = Get-ChildItem $x -Recurse -Filter openvpn.exe | Select-Object -First 1
  if (-not $exe) { throw 'openvpn.exe not found in the MSI' }
  $b = Join-Path $w 'b'
  New-Item -ItemType Directory -Path $b | Out-Null
  Copy-Item (Join-Path $exe.DirectoryName '*') $b -Recurse
  $inf = Get-ChildItem $x -Recurse -Filter *.inf
  if ($inf) {
    $d = Join-Path $b 'drivers'
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    foreach ($f in $inf) { Copy-Item $f.DirectoryName (Join-Path $d $f.Directory.Name) -Recurse -Force }
  }
  New-Item -ItemType Directory -Path (Split-Path $Out) -Force | Out-Null
  tar -C $b -czf $Out .
  if ($LASTEXITCODE -ne 0) { throw 'tar failed' }
} finally {
  Remove-Item $w -Recurse -Force -ErrorAction SilentlyContinue
}
