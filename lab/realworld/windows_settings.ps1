# What an administrator sees of the settings Sussus reads at level config, as JSON (the
# real-world check).
#
#   powershell -File windows_settings.ps1 -Out settings.json            only reads
#   powershell -File windows_settings.ps1 -Out settings.json -Weaken    makes them weak first
#
# Windows' own tools are asked, not the registry values Sussus reads, except for the protection
# of LSA, which has no other. -Weaken is for a machine that is thrown away afterwards: it adds
# the SMBv1 server, stops asking for the login before a Remote Desktop session and switches the
# protection of LSA off. Nothing of it takes effect before a restart but the second. GitHub's
# machines have no files for the SMBv1 server: asking for them took ten minutes and gave none.
# Windows PowerShell 5.1, as an administrator.
param([Parameter(Mandatory)][string]$Out, [switch]$Weaken)
$ErrorActionPreference = 'Stop'
$feature = 'SMB1Protocol-Server'
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'

function Get-RemoteDesktop($class, $filter) {
    Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName $class -Filter $filter
}
function Get-Value($path, $name) {
    $key = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
    if ($key) { $key.GetValue($name) }
}

if ($Weaken) {
    $state = [string](Get-WindowsOptionalFeature -Online -FeatureName $feature).State
    if ($state -eq 'DisabledWithPayloadRemoved') {
        "the SMBv1 server was not added: this machine does not have its files"
    } else {
        try {
            Enable-WindowsOptionalFeature -Online -FeatureName $feature -All -NoRestart -WarningAction SilentlyContinue | Out-Null
        } catch {
            "the SMBv1 server could not be added: $_"
        }
    }
    $listener = Get-RemoteDesktop Win32_TSGeneralSetting "TerminalName='RDP-Tcp'"
    $done = Invoke-CimMethod -InputObject $listener -MethodName SetUserAuthenticationRequired -Arguments @{ UserAuthenticationRequired = [uint32]0 }
    if ($done.ReturnValue) { throw "SetUserAuthenticationRequired: $($done.ReturnValue)" }
    New-ItemProperty -LiteralPath $lsa -Name RunAsPPL -Value 0 -PropertyType DWord -Force | Out-Null
}

$driver = Get-CimInstance Win32_SystemDriver -Filter "Name='srv'"
$answer = [ordered]@{
    smb1_feature      = [string](Get-WindowsOptionalFeature -Online -FeatureName $feature).State
    smb1_driver       = [string]$driver.StartMode  # empty: Windows knows no such driver
    smb1_on           = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol
    file_sharing      = [string](Get-Service LanmanServer).StartType
    remote_desktop    = [int](Get-RemoteDesktop Win32_TerminalServiceSetting $null).AllowTSConnections
    remote_service    = [string](Get-Service TermService).StartType
    login_first       = [int](Get-RemoteDesktop Win32_TSGeneralSetting "TerminalName='RDP-Tcp'").UserAuthenticationRequired
    lsa_protection    = Get-Value $lsa 'RunAsPPL'
    lsa_policy        = Get-Value $policy 'RunAsPPL'
}
$json = ConvertTo-Json $answer
[IO.File]::WriteAllText($Out, $json)  # UTF-8 without a mark
$json
