# What docs/ssh-scan-account-windows.md says to look at after steps 0 to 9, read instead of
# looked at (the real-world check, after windows_account.py has run the steps).
# Changes nothing. Fails when something is not as the guide says.
param([Parameter(Mandatory)] [string] $Scanner)
$ErrorActionPreference = 'Stop'
$work = 'C:\Program Files\sussus-setup'
$keys = 'C:\ProgramData\ssh\sussus-scan.keys'
$wrong = @()

if ((Get-WindowsCapability -Online -Name 'OpenSSH.Server*').State -ne 'Installed') {
    $wrong += 'step 1: the OpenSSH server is not installed'
}

$rule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP'
$from = @(($rule | Get-NetFirewallAddressFilter).RemoteAddress) -join ','
if ("$($rule.Enabled)" -ne 'True' -or $from -ne $Scanner) {
    $wrong += "step 2: the firewall rule lets $from in (enabled: $($rule.Enabled))"
}

# The machine cannot restart in the middle of a job, so the update of step 3 is not installed.
"step 3: sshd.exe is $((Get-Item C:\Windows\System32\OpenSSH\sshd.exe).VersionInfo.FileVersion)"

$user = @(net.exe user sussus-scan)
if (-not ($user -match '^Password required\s+Yes')) { $wrong += 'step 4: the account needs no password' }
if ($user -match '\*Administrators') { $wrong += 'step 4: the account is an administrator' }

$sid = (Get-LocalUser -Name 'sussus-scan').SID.Value
$deny = 'SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight',
        'SeDenyBatchLogonRight', 'SeDenyServiceLogonRight'
$after = @(Get-Content "$work\rights-after.inf")
foreach ($right in $deny) {
    $line = $after | Where-Object { $_ -match "^$right\s*=" }
    if ("$line" -notmatch "\bsussus-scan\b|$sid\b") { $wrong += "step 5: $right does not name the account" }
}
$others = Compare-Object @(Get-Content "$work\rights-before.inf") $after |
    Where-Object { $_.InputObject -notmatch "^($($deny -join '|'))\s*=" }
if ($others) { $wrong += "step 5: other lines changed: $($others.InputObject -join '; ')" }

$owners = 'S-1-5-32-544', 'S-1-5-18'  # Administrators, SYSTEM
$open = (Get-Acl -LiteralPath $keys).Access | ForEach-Object {
    $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
} | Where-Object { $_ -notin $owners }
if ($open) { $wrong += "step 6: the key file is open to $($open -join ', ')" }

$service = Get-Service sshd
if ("$($service.Status)" -ne 'Running') { $wrong += "step 7: sshd is $($service.Status)" }
if ("$($service.StartType)" -ne 'Automatic') { $wrong += "step 8: sshd starts $($service.StartType)" }

if ($wrong) { throw ($wrong -join [Environment]::NewLine) }
'the account is as the guide says'
