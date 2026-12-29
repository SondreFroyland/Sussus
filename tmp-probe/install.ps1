# Temporary: what the list of installed programs says for each program, measured on GitHub-hosted runners.
param([string]$Group)
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$out = Join-Path $PWD 'probe-out'; New-Item -ItemType Directory -Force $out | Out-Null
$log = "$out\install-$Group.txt"
function Note($t) { Write-Host "$t"; Add-Content -Encoding utf8 $log "$t" }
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
# An item is a Chocolatey package (id@version), a winget package (winget:id) or a file with its silent switches.
$pf = 'C:\Windows\System32\msiexec.exe'
$groups = @{
  desk3 = @(
    'https://swupdate.openvpn.org/community/releases/OpenVPN-2.6.8-I001-amd64.msi',
    'https://downloadarchive.documentfoundation.org/libreoffice/old/7.6.7.2/win/x86_64/LibreOffice_7.6.7.2_Win_x86-64.msi',
    'https://download.oracle.com/java/17/archive/jdk-17.0.9_windows-x64_bin.msi',
    'https://download.oracle.com/java/21/latest/jdk-21_windows-x64_bin.msi',
    'https://ardownload2.adobe.com/pub/adobe/reader/win/Acrobat2020/2000130002/AcroRdr20202000130002_MUI.exe /sAll /rs /msi EULA_ACCEPT=YES',
    'https://zoom.us/client/latest/ZoomInstallerFull.msi?archType=x64',
    'https://download.mozilla.org/?product=thunderbird-latest-ssl&os=win64&lang=en-US /S',
    'https://download.mozilla.org/?product=firefox-latest-ssl&os=win64&lang=nb-NO /S',
    'vmware-tools', 'virtualbox@7.0.14', 'teamviewer@15.45.3', 'openvpn-connect', 'winget:Citrix.Workspace', 'winget:Cisco.Webex', 'plexmediaserver')
  server2 = @(
    'https://archive.apache.org/dist/tomcat/tomcat-9/v9.0.80/bin/apache-tomcat-9.0.80.exe /S',
    'https://archive.apache.org/dist/tomcat/tomcat-10/v10.1.12/bin/apache-tomcat-10.1.12.exe /S',
    'https://cdn.papercut.com/web/products/ng-mf/installers/ng/22.x/pcng-setup-22.0.4.65114.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART',
    'winget:PaperCut.PaperCutNG', 'winget:ConnectWise.ScreenConnect', 'winget:SimpleHelp.SimpleHelp', 'winget:SolarWinds.Serv-U',
    'https://product-downloads.atlassian.com/software/confluence/downloads/atlassian-confluence-8.5.3-x64.exe -q',
    'winget:Splunk.Splunk', 'winget:Zabbix.Agent2', 'zabbix-agent', 'xampp-81', 'teamcity', 'winget:ManageEngine.EndpointCentral',
    'winget:Rarlab.UnRAR', 'winget:Oracle.MySQL', 'winget:MongoDB.Server')
  sql2 = 'sql-server-express@2022.16.0.1000', 'sql-server-2022-cumulative-update', 'sql-server-management-studio', 'winget:Microsoft.SQLServerManagementStudio'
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
function Limited($file, $arguments, $seconds) {
  # One program that waits for an answer must not cost the rest of the job.
  $o = Join-Path $env:TEMP 'step.txt'
  $p = if ($arguments) { Start-Process $file -ArgumentList $arguments -PassThru -NoNewWindow -RedirectStandardOutput $o } else { Start-Process $file -PassThru -NoNewWindow -RedirectStandardOutput $o }
  $null = $p.Handle
  if (-not $p.WaitForExit($seconds * 1000)) { taskkill /PID $p.Id /T /F | Out-Null; return "stopped after $seconds s" }
  if ($p.ExitCode -notin 0, 3010, 1641) { Get-Content $o -Tail 6 | ForEach-Object { Note "    $_" } }
  "exit $($p.ExitCode)"
}
foreach ($item in $groups[$Group]) {
  $t = Get-Date
  $limit = if ($Group -eq 'sql2') { 1800 } else { 420 }
  if ($item -like 'https:*') {
    $url, $switches = $item -split ' ', 2
    $file = Join-Path $env:TEMP "setup-$([guid]::NewGuid().ToString('N').Substring(0, 6)).$(if ($url -match '\.msi') { 'msi' } else { 'exe' })"
    curl.exe -sSL --max-time 300 --fail -o $file $url
    if ($LASTEXITCODE) { Note "== $item : download failed ($LASTEXITCODE)"; continue }
    $result = if ($file -like '*.msi') { Limited $pf "/i `"$file`" /qn /norestart" $limit } else { Limited $file $switches $limit }
  }
  elseif ($item -like 'winget:*') {
    $id = $item.Substring(7)
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { Note "== $item : no winget"; continue }
    $result = Limited (Get-Command winget).Source "install --id $id -e --silent --accept-source-agreements --accept-package-agreements --disable-interactivity --source winget" $limit
  }
  else {
    $id, $version = $item -split '@'
    $a = "install $id -y --no-progress --limit-output --execution-timeout $limit --allow-downgrade"
    if ($version) { $a += " --version $version" }
    $result = Limited (Get-Command choco).Source $a ($limit + 30)
  }
  Note "== $item : $result, $([int]((Get-Date) - $t).TotalSeconds) s"
  Show $item
}
if ($Group -like 'office*') {
  $product, $channel = @{ office365 = @('O365ProPlusRetail', 'MonthlyEnterprise'); office2024 = @('ProPlus2024Volume', 'PerpetualVL2024') }[$Group]
  $setup = Get-Item (Join-Path $PWD 'odt-setup.exe') -ErrorAction SilentlyContinue
  if (-not $setup) { curl.exe -sSL --max-time 300 --fail -o odt-setup.exe https://officecdn.microsoft.com/pr/wsus/setup.exe; $setup = Get-Item odt-setup.exe }
  Note "setup: $($setup.FullName) $($setup.VersionInfo.FileVersionRaw)"
  "<Configuration><Add OfficeClientEdition=`"64`" Channel=`"$channel`"><Product ID=`"$product`"><Language ID=`"en-us`" /></Product></Add><Display Level=`"None`" AcceptEULA=`"TRUE`" /></Configuration>" | Set-Content office.xml
  $t = Get-Date
  $result = Limited $setup.FullName "/configure `"$PWD\office.xml`"" 2400
  Note "$result, $([int]((Get-Date) - $t).TotalSeconds) s"
  Show 'office'
  foreach ($exe in 'WINWORD.EXE', 'EXCEL.EXE') { Get-Item "C:\Program Files\Microsoft Office\root\Office16\$exe" -ErrorAction SilentlyContinue | ForEach-Object { Note "  $exe $($_.VersionInfo.FileVersionRaw)" } }
}
if ($Group -eq 'sql2') { sqlcmd -S '.\SQLEXPRESS' -E -Q "SELECT @@VERSION, SERVERPROPERTY('ProductVersion')" 2>&1 | Out-String | ForEach-Object { Note $_ } }
exit 0
