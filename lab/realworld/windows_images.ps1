# The positive control of the Windows check: older Windows images, read in containers.
#
#   windows_images.ps1 -Work DIR -Images IMAGE@DIGEST, ...            (PowerShell 7)
#
# For every image, DIR\images\<n> gets the raw answers of the eight registry commands of level inventory
# (registry.cmd, written by windows_compare.py) and what Microsoft's update agent says is missing,
# from Microsoft's offline catalogue: a container has no working Windows Update of its own.
param([Parameter(Mandatory)][string]$Work, [Parameter(Mandatory)][string[]]$Images)
$ErrorActionPreference = 'Stop'
$cabDir = Join-Path $Work 'cab'
New-Item -ItemType Directory -Force $cabDir | Out-Null
$cab = Join-Path $cabDir 'wsusscn2.cab'
curl.exe -fsSL --retry 3 -o $cab https://catalog.s.download.windowsupdate.com/microsoftupdate/v6/wsusscan/wsusscn2.cab
if ($LASTEXITCODE) { throw "wsusscn2.cab: curl exit status $LASTEXITCODE" }
$signature = Get-AuthenticodeSignature $cab
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '^CN=Microsoft Corporation, O=Microsoft Corporation,') {
    throw "wsusscn2.cab: signature $($signature.Status), signer $($signature.SignerCertificate.Subject)"
}
"wsusscn2.cab: $((Get-Item $cab).Length) bytes, signed by Microsoft Corporation"
$n = 0
foreach ($image in $Images) {
    $n++
    $dir = Join-Path $Work "images\$n"
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item (Join-Path $PSScriptRoot 'windows_agent.ps1') $dir
    Copy-Item (Join-Path $Work 'registry.cmd') $dir
    Set-Content (Join-Path $dir 'image.txt') $image
    $start = Get-Date
    docker pull -q $image
    if ($LASTEXITCODE) { throw "docker pull $image failed" }
    $pulled = Get-Date
    docker run --rm --isolation=process -v "${dir}:C:\check" $image cmd /c C:\check\registry.cmd
    docker run --rm --isolation=process -v "${dir}:C:\check" -v "${cabDir}:C:\cab" $image `
        powershell -NoProfile -ExecutionPolicy Bypass -File C:\check\windows_agent.ps1 -Out C:\check\agent.json -Cab C:\cab\wsusscn2.cab
    if ($LASTEXITCODE) { throw "$image`: the update agent's script failed" }
    "$image`: pull $([int]($pulled - $start).TotalSeconds) s, read $([int]((Get-Date) - $pulled).TotalSeconds) s"
}
exit 0
