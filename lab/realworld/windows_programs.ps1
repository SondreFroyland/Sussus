# What the machine itself says of its installed programs, as JSON (the real-world check).
#
#   powershell -File windows_programs.ps1 -Out programs.json
#
# Read without Sussus and without reg.exe, as an administrator: how many entries with a name each
# of Windows' two lists has, and the version that some programs give themselves, printed by the
# program or written in its file. It installs nothing and changes nothing. windows_programs.py
# compares. Windows PowerShell 5.1.
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'

function Get-NameCount($view) {
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
    $list = $machine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
    @($list.GetSubKeyNames() | Where-Object { "$($list.OpenSubKey($_).GetValue('DisplayName'))".Trim() }).Count
}

# Sussus's word for the program, its files on GitHub's machines, and the argument that makes it
# print its version ('': the version in the file is read, because the program opens a window).
$programs = @(
    @('7-zip', "$env:ProgramFiles\7-Zip\7zFM.exe", ''),
    @('chrome', "$env:ProgramFiles\Google\Chrome\Application\chrome.exe", ''),
    @('firefox', "$env:ProgramFiles\Mozilla Firefox\firefox.exe", ''),
    @('git', "$env:ProgramFiles\Git\cmd\git.exe", '--version'),
    @('mongodb', "$env:ProgramFiles\MongoDB\Server\*\bin\mongod.exe", '--version'),
    @('mysql', "$env:ProgramFiles\MySQL\MySQL Server *\bin\mysqld.exe", '--version'),
    @('nodejs', "$env:ProgramFiles\nodejs\node.exe", '--version'),
    @('postgresql', "$env:ProgramFiles\PostgreSQL\*\bin\postgres.exe", '--version'),
    @('python', "$env:RUNNER_TOOL_CACHE\Python\*\*\python.exe", '--version')
)
$found = foreach ($program in $programs) {
    $key, $path, $argument = $program
    foreach ($file in @(Get-Item -Path $path -ErrorAction SilentlyContinue)) {
        try {
            $said = if ($argument) { @(& $file.FullName $argument)[0] } else { $file.VersionInfo.ProductVersion }
        } catch {
            $said = "error: $_"
        }
        [ordered]@{ program = $key; file = $file.FullName; said = [string]$said }
    }
}
$answer = [ordered]@{
    names    = [ordered]@{ '64' = Get-NameCount 'Registry64'; '32' = Get-NameCount 'Registry32' }
    programs = @($found)
}
$json = ConvertTo-Json $answer -Depth 4
[IO.File]::WriteAllText($Out, $json)  # UTF-8 without a mark
$json
