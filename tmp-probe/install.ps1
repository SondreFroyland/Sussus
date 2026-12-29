# Temporary: what the list of installed programs says for each program, measured on GitHub-hosted runners.
param([string]$Group)
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$out = Join-Path $PWD 'probe-out'; New-Item -ItemType Directory -Force $out | Out-Null
$log = "$out\install-$Group.txt"
function Note($t) { "$t" | Tee-Object -Append $log }
function Entries {
  $all = @{}
  foreach ($view in 'Registry64', 'Registry32') {
    foreach ($hive in 'LocalMachine', 'CurrentUser') {
      $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
      $root = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
      if (-not $root) { continue }
      foreach ($name in $root.GetSubKeyNames()) {
        $k = $root.OpenSubKey($name)
        $icon = "$($k.GetValue('DisplayIcon'))".Trim('"') -replace ',-?\d+$', ''
        $file = if ($icon -and (Test-Path -LiteralPath $icon -PathType Leaf)) { (Get-Item -LiteralPath $icon).VersionInfo.FileVersionRaw }
        $all["$hive $view $name"] = "name=[$($k.GetValue('DisplayName'))] version=[$($k.GetValue('DisplayVersion'))] publisher=[$($k.GetValue('Publisher'))] system=[$($k.GetValue('SystemComponent'))] icon=[$icon] file=[$file]"
      }
    }
  }
  $all
}
$groups = @{
  desk1 = 'putty.install@0.78', 'winscp.install@6.1.1', 'notepadplusplus.install@8.5.4', 'notepadplusplus.install', 'vlc.install@3.0.18', 'vlc.install', 'keepass.install@2.53', 'winrar@6.22', 'winrar', '7zip.install@22.1', 'firefoxesr@115.10.0', 'firefoxesr', 'thunderbird@115.10.0', 'thunderbird', 'gimp@2.10.34', 'filezilla@3.65.0', 'wireshark@4.2.0', 'irfanview'
  desk2 = 'libreoffice-still@7.6.7', 'libreoffice-fresh', 'foxitreader', 'adobereader', 'jre8@8.0.391', 'jre8', 'teamviewer', 'teamviewer.host', 'anydesk.install', 'openvpn@2.6.8', 'openvpn', 'openvpn-connect', 'zoom', 'virtualbox@7.0.14', 'vmware-tools@12.3.0.22234872', 'vmware-tools', 'plexmediaserver', 'imagemagick.app@7.1.1.1500', 'citrix-workspace', 'temurin17'
  server1 = 'mariadb@10.6.16', 'mariadb', 'jenkins@2.426.1', 'jenkins', 'grafana@10.2.0', 'splunk-universalforwarder', 'filezilla.server', 'papercut-ng', 'nmap', 'forticlientvpn', 'veeam-agent', 'screenconnect', 'couchdb', 'docker-desktop@4.25.0', 'tightvnc', 'ultravnc', 'postgresql16', 'nodejs-lts@20.9.0', 'python311@3.11.5', 'strawberryperl@5.32.1.1'
  sql = 'sql-server-express@2022.16.0.1000', 'sql-server-management-studio@19.1.0', 'azure-data-studio@1.44.0', 'powershell-core@7.4.0', 'dotnet-8.0-runtime@8.0.0'
  office365 = @(); office2024 = @()
}
$before = Entries
Note "== $Group on $((Get-CimInstance Win32_OperatingSystem).Caption), $($before.Count) entries before"
function Show($what) {
  $script:after = Entries
  foreach ($k in ($after.Keys | Sort-Object)) { if ($before[$k] -ne $after[$k]) { Note "  + $k`n      $($after[$k])" } }
  foreach ($k in ($before.Keys | Sort-Object)) { if (-not $after.ContainsKey($k)) { Note "  - $k" } }
  $script:before = $after
}
foreach ($item in $groups[$Group]) {
  $id, $version = $item -split '@'
  $a = @('install', $id, '-y', '--no-progress', '--limit-output', '--execution-timeout', '480', '--allow-downgrade')
  if ($version) { $a += '--version', $version }
  $t = Get-Date
  $text = & choco @a 2>&1 | Out-String
  Note "== $item : exit $LASTEXITCODE, $([int]((Get-Date) - $t).TotalSeconds) s"
  if ($LASTEXITCODE -notin 0, 3010, 1641) { Note (($text -split "`n" | Select-Object -Last 6) -join "`n") }
  Show $item
}
if ($Group -like 'office*') {
  $product, $channel = @{ office365 = @('O365ProPlusRetail', 'MonthlyEnterprise'); office2024 = @('ProPlus2024Volume', 'PerpetualVL2024') }[$Group]
  & choco install office-deployment-tool -y --no-progress --limit-output 2>&1 | Out-String | ForEach-Object { Note $_ }
  $setup = Get-ChildItem 'C:\Program Files\OfficeDeploymentTool', 'C:\ProgramData\chocolatey\lib\office-deployment-tool' -Recurse -Filter setup.exe -ErrorAction SilentlyContinue | Select-Object -First 1
  Note "setup: $($setup.FullName) $($setup.VersionInfo.FileVersionRaw)"
  "<Configuration><Add OfficeClientEdition=`"64`" Channel=`"$channel`"><Product ID=`"$product`"><Language ID=`"en-us`" /></Product></Add><Display Level=`"None`" AcceptEULA=`"TRUE`" /></Configuration>" | Set-Content office.xml
  $t = Get-Date
  & $setup.FullName /configure "$PWD\office.xml"
  Note "exit $LASTEXITCODE, $([int]((Get-Date) - $t).TotalSeconds) s"
  Show 'office'
  foreach ($exe in 'WINWORD.EXE', 'EXCEL.EXE') { Get-Item "C:\Program Files\Microsoft Office\root\Office16\$exe" -ErrorAction SilentlyContinue | ForEach-Object { Note "  $exe $($_.VersionInfo.FileVersionRaw)" } }
}
if ($Group -eq 'sql') { sqlcmd -S '.\SQLEXPRESS' -E -Q "SELECT @@VERSION, SERVERPROPERTY('ProductVersion')" 2>&1 | Out-String | ForEach-Object { Note $_ } }
exit 0
