# Copies config\web.<ELMAH_MODE>.config to the site, adds the MVC assemblies for the
# mvc-* modes, then runs the base image's entrypoint (IIS ServiceMonitor for w3svc),
# which keeps the container alive as long as IIS runs.
$ErrorActionPreference = 'Stop'
$mode = $env:ELMAH_MODE
if (-not $mode) { $mode = 'classic-open' }
$config = "C:\lab\config\web.$mode.config"
if (-not (Test-Path -LiteralPath $config)) { throw "unknown ELMAH_MODE '$mode'" }
Copy-Item -LiteralPath $config -Destination 'C:\inetpub\wwwroot\web.config' -Force
if ($mode -like 'mvc-*') {
    Copy-Item -Path 'C:\lab\bin-mvc\*' -Destination 'C:\inetpub\wwwroot\bin\' -Force
}
Write-Output "ELMAH_MODE=$mode"
& 'C:\ServiceMonitor.exe' w3svc
exit $LASTEXITCODE
