# What Microsoft's own update agent says this machine misses, as JSON (the real-world check).
#
#   powershell -File windows_agent.ps1 -Out agent.json                      asks Windows Update
#   powershell -File windows_agent.ps1 -Out agent.json -Cab wsusscn2.cab    asks the offline catalogue
#
# It searches and installs nothing. Windows PowerShell 5.1; also run inside the container images.
param([Parameter(Mandatory)][string]$Out, [string]$Cab)
$ErrorActionPreference = 'Stop'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$answer = [ordered]@{
    build   = "$($cv.CurrentBuildNumber).$($cv.UBR)"
    product = [string]$cv.ProductName
    source  = $(if ($Cab) { 'offline' } else { 'online' })
    result  = 0
    seconds = 0
    error   = ''
    updates = @()
}
$start = Get-Date
$tries = $(if ($Cab) { 1 } else { 3 })
for ($i = 1; $i -le $tries; $i++) {
    try {
        if ((Get-Service wuauserv).StartType -eq 'Disabled') { Set-Service wuauserv -StartupType Manual }
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        if ($Cab) {
            $manager = New-Object -ComObject Microsoft.Update.ServiceManager
            $service = $manager.AddScanPackageService('Offline Sync Service', $Cab, 1)
            $searcher.ServerSelection = 3  # ssOthers: the service named below
            $searcher.ServiceID = $service.ServiceID.ToString()
        }
        $found = $searcher.Search("IsInstalled=0 and Type='Software'")
        $answer.result = [int]$found.ResultCode
        $answer.updates = @($found.Updates | ForEach-Object {
                [ordered]@{
                    title      = [string]$_.Title
                    kbs        = @($_.KBArticleIDs | ForEach-Object { [string]$_ })
                    severity   = [string]$_.MsrcSeverity
                    optional   = [bool]$_.BrowseOnly
                    categories = @($_.Categories | ForEach-Object { [string]$_.Name })
                }
            })
        $answer.error = ''
        if ($answer.result -eq 2) { break }  # orcSucceeded
    } catch {
        $answer.error = "$_"
    }
    if ($i -lt $tries) { Start-Sleep -Seconds 30 }
}
$answer.seconds = [int]((Get-Date) - $start).TotalSeconds
$json = ConvertTo-Json $answer -Depth 5
[IO.File]::WriteAllText($Out, $json)  # UTF-8 without a mark
$json
