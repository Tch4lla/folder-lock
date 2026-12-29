# Removes the menu entry and the .flock double-click. Keeps the program and every locked folder.
$ErrorActionPreference = 'Stop'
foreach ($key in 'Directory\shell\FolderLock', '.flock', 'FolderLock.File') {
    $path = "HKCU:\Software\Classes\$key"
    if (Test-Path $path) { Remove-Item $path -Recurse }
}
& "$env:WINDIR\System32\ie4uinit.exe" -show
Write-Host "Folder Lock is uninstalled. To open any .flock files you still have, run install.ps1 again. The program is still in $PSScriptRoot."
