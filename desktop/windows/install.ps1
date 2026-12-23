# Install the desktop app, from the directory with weft.exe and
# weft-desktop.exe (this script's), for all users: into
# C:\Program Files\Weft, with its service. It asks to run as administrator.
#
#   powershell -ExecutionPolicy Bypass -File install.ps1 [-Uninstall]
param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($Uninstall) { $arguments += ' -Uninstall' }
    $process = Start-Process powershell.exe -Verb RunAs -ArgumentList $arguments -Wait -PassThru
    exit $process.ExitCode
}

$directory = Join-Path $env:ProgramFiles 'Weft'
$weft = Join-Path $directory 'weft.exe'
$desktop = Join-Path $directory 'weft-desktop.exe'
$shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Weft.lnk'

function Stop-Weft {
    # the window and the icon: their files are in use
    Get-Process weft-desktop -ErrorAction SilentlyContinue |
        Where-Object Path -eq $desktop | Stop-Process -Force
    if (Test-Path $weft) {
        & $weft service uninstall
        if ($LASTEXITCODE -ne 0) { throw 'the service does not stop' }
    }
}

Stop-Weft
if ($Uninstall) {
    if (Test-Path $shortcut) { Remove-Item $shortcut }
    foreach ($file in $weft, $desktop) { if (Test-Path $file) { Remove-Item $file } }
    # networks, with their keys, stay in C:\ProgramData\weft
    if ((Test-Path $directory) -and -not (Get-ChildItem $directory)) { Remove-Item $directory }
    'Weft is gone. The networks are still in C:\ProgramData\weft.'
    exit 0
}
New-Item -ItemType Directory -Force $directory | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'weft.exe'), (Join-Path $PSScriptRoot 'weft-desktop.exe') $directory
& $weft service install
if ($LASTEXITCODE -ne 0) { throw 'the service does not start' }
$link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
$link.TargetPath = $desktop
$link.Description = 'Connect this computer to Weft networks'
$link.Save()
'Installed: Weft is in the Start menu.'
