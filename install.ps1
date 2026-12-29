# Builds Folder Lock and adds "Lock folder" to the right-click menu, for the current user only.
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'FolderLock.exe'
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$sources = 'FolderLock.cs', 'Windows.cs', 'SelfTest.cs' | ForEach-Object { Join-Path $PSScriptRoot $_ }

& $csc -nologo -optimize+ -target:winexe -platform:x64 "-out:$exe" -r:System.Windows.Forms.dll -r:System.Drawing.dll -r:System.Core.dll $sources
if ($LASTEXITCODE -ne 0) { throw 'Folder Lock could not be built. If it is open, close it and try again.' }

function Set-Key($path, $value) { New-Item -Path $path -Force | Out-Null; Set-Item -Path $path -Value $value }

$classes = 'HKCU:\Software\Classes'
Set-Key "$classes\Directory\shell\FolderLock" 'Lock folder'
Set-ItemProperty "$classes\Directory\shell\FolderLock" -Name Icon -Value "$env:WINDIR\System32\shell32.dll,47"
Set-ItemProperty "$classes\Directory\shell\FolderLock" -Name MultiSelectModel -Value 'Single'
Set-Key "$classes\Directory\shell\FolderLock\command" "`"$exe`" lock `"%1`""
Set-Key "$classes\.flock" 'FolderLock.File'
Set-Key "$classes\FolderLock.File" 'Locked folder'
Set-Key "$classes\FolderLock.File\DefaultIcon" "$env:WINDIR\System32\shell32.dll,47"
Set-Key "$classes\FolderLock.File\shell\open\command" "`"$exe`" unlock `"%1`""
& "$env:WINDIR\System32\ie4uinit.exe" -show
Write-Host 'Folder Lock is installed. Right-click a folder, choose "Show more options", then "Lock folder".'
