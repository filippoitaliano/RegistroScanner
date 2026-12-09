param(
  [Parameter(Mandatory = $true)][string]$Pattern,   # regex dei nomi distintivi: programma, produttore, eseguibili, servizi, driver (es. 'contoso|fabrikamsvc')
  [Parameter(Mandatory = $true)][string]$Out,       # file di testo dell'inventario
  [int]$Profondita = 1                              # livelli di sottocartelle esplorati nelle aree note
)
# Inventario in sola lettura di tutto cio' che un programma lascia sul sistema.
# Da eseguire prima della disinstallazione, dopo, e dopo il riavvio: il confronto dei tre file mostra cosa resta.
$ErrorActionPreference = 'SilentlyContinue'
$o = New-Object System.Collections.Generic.List[string]
function W($s) { $o.Add([string]$s) }
function M([string]$s) { $s -and $s -match $Pattern }

W "== PROCESSI"
Get-Process | Where-Object { (M $_.Name) -or (M $_.Path) } | ForEach-Object { W ("{0}`t{1}`t{2}" -f $_.Name, $_.Id, $_.Path) }

W "== SERVIZI"
Get-CimInstance Win32_Service | Where-Object { M ($_.Name + ' ' + $_.DisplayName + ' ' + $_.PathName) } | ForEach-Object { W ("{0}`t{1}`t{2}`t{3}`t{4}" -f $_.Name, $_.DisplayName, $_.State, $_.StartMode, $_.PathName) }

W "== DRIVER"
Get-CimInstance Win32_SystemDriver | Where-Object { M ($_.Name + ' ' + $_.DisplayName + ' ' + $_.PathName) } | ForEach-Object { W ("{0}`t{1}`t{2}`t{3}" -f $_.Name, $_.State, $_.StartMode, $_.PathName) }
# Driver registrati ma non caricati (Win32_SystemDriver non li mostra sempre)
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' | ForEach-Object {
  $v = Get-ItemProperty $_.PSPath
  if ((M $_.PSChildName) -or (M $v.ImagePath) -or (M $v.DisplayName)) { W ("chiave servizio: {0}`tStart={1}`t{2}" -f $_.Name, $v.Start, $v.ImagePath) }
}

W "== VOCI DI DISINSTALLAZIONE"
$roots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
foreach ($k in $roots) {
  foreach ($c in (Get-ChildItem $k)) {
    $v = Get-ItemProperty $c.PSPath
    if (M ($v.DisplayName + ' ' + $v.Publisher + ' ' + $c.PSChildName + ' ' + $v.InstallLocation)) {
      W ("{0}`n   Nome={1} | Editore={2} | Versione={3}`n   Cartella={4}`n   Disinstalla={5}`n   Silenziosa={6}" -f $c.Name, $v.DisplayName, $v.Publisher, $v.DisplayVersion, $v.InstallLocation, $v.UninstallString, $v.QuietUninstallString)
    }
  }
}

W "== PACCHETTI APPX"
Get-AppxPackage | Where-Object { M ($_.Name + ' ' + $_.Publisher + ' ' + $_.InstallLocation) } | ForEach-Object { W $_.PackageFullName }

W "== ATTIVITA PIANIFICATE"
Get-ScheduledTask | Where-Object { M ($_.TaskPath + $_.TaskName + ' ' + (($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' ')) } | ForEach-Object { W ("{0}{1}`t{2}" -f $_.TaskPath, $_.TaskName, $_.State) }

W "== AVVIO AUTOMATICO"
foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce') {
  $v = Get-ItemProperty $k
  if ($v) { $v.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and (M ($_.Name + ' ' + $_.Value)) } | ForEach-Object { W ("{0} :: {1} = {2}" -f $k, $_.Name, $_.Value) } }
}
foreach ($d in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
  Get-ChildItem -LiteralPath $d -Force | Where-Object { M $_.Name } | ForEach-Object { W $_.FullName }
}

W "== CHIAVI SOFTWARE (produttore/programma)"
foreach ($k in 'HKCU:\Software', 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') {
  Get-ChildItem $k | Where-Object { M $_.PSChildName } | ForEach-Object { W $_.Name }
}

W "== PROTOCOLLI E CLASSI"
foreach ($r in 'HKCU:\Software\Classes', 'HKLM:\SOFTWARE\Classes') {
  Get-ChildItem $r | Where-Object { M $_.PSChildName } | ForEach-Object {
    $cmd = (Get-ItemProperty (Join-Path $_.PSPath 'shell\open\command'))."(default)"
    W ("{0}`t{1}" -f $_.Name, $cmd)
  }
}

W "== REGOLE FIREWALL"
Get-NetFirewallRule | Where-Object { M $_.DisplayName } | ForEach-Object { W ("{0}`t{1}`t{2}" -f $_.DisplayName, $_.Direction, $_.Enabled) }
Get-NetFirewallApplicationFilter | Where-Object { M $_.Program } | Select-Object -ExpandProperty Program -Unique | ForEach-Object { W ("programma: {0}" -f $_) }

W "== CARTELLE"
$aree = @($env:ProgramW6432, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:LOCALAPPDATA, (Join-Path $env:LOCALAPPDATA 'Programs'),
  (Join-Path $env:USERPROFILE 'AppData\LocalLow'), $env:APPDATA, [Environment]::GetFolderPath('MyDocuments'),
  (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'My Games'), (Join-Path $env:USERPROFILE 'Saved Games'), $env:TEMP)
foreach ($drv in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) { $aree += ($drv.DeviceID + '\') }
$viste = @{}
function Cerca([string]$base, [int]$liv) {
  foreach ($d in (Get-ChildItem -LiteralPath $base -Directory -Force)) {
    if ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
    if (M $d.Name) {
      if ($viste.ContainsKey($d.FullName.ToLowerInvariant())) { continue }
      $viste[$d.FullName.ToLowerInvariant()] = $true
      $f = Get-ChildItem -LiteralPath $d.FullName -Recurse -Force -File
      $mb = ($f | Measure-Object Length -Sum).Sum / 1MB
      $exe = @($f | Where-Object { $_.Extension -in '.exe', '.dll', '.sys' }).Count
      W ("{0}`t{1:N1} MB`t{2} file`t{3} eseguibili" -f $d.FullName, $mb, @($f).Count, $exe)
    } elseif ($liv -gt 0) { Cerca $d.FullName ($liv - 1) }
  }
}
foreach ($a in $aree) { if ($a -and (Test-Path -LiteralPath $a)) { Cerca $a $Profondita } }
# Librerie Steam: cartelle di gioco
$steam = (Get-ItemProperty 'HKCU:\Software\Valve\Steam').SteamPath
if ($steam) {
  $libs = @($steam -replace '/', '\')
  $vdf = Join-Path $libs[0] 'steamapps\libraryfolders.vdf'
  if (Test-Path $vdf) { Select-String -Path $vdf -Pattern '"path"\s+"([^"]+)"' | ForEach-Object { $libs += ($_.Matches[0].Groups[1].Value -replace '\\\\', '\') } }
  foreach ($l in ($libs | Sort-Object { $_.ToLowerInvariant() } -Unique)) { $c = Join-Path $l 'steamapps\common'; if (Test-Path $c) { Cerca $c 0 } }
}

W "== COLLEGAMENTI (menu Start, Desktop)"
$sh = New-Object -ComObject WScript.Shell
foreach ($r in [Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('CommonPrograms'), [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonDesktopDirectory')) {
  Get-ChildItem -LiteralPath $r -Recurse -Force | ForEach-Object {
    $t = if ($_.Extension -eq '.lnk') { $sh.CreateShortcut($_.FullName).TargetPath } else { '' }
    if ((M $_.Name) -or (M $t)) { W ("{0}`t-> {1}" -f $_.FullName, $t) }
  }
}

$o | Out-File -FilePath $Out -Encoding utf8
"Inventario scritto in $Out"
# Riepilogo: righe trovate per sezione
$sez = $null; $n = 0
foreach ($l in @($o) + '== FINE') { if ($l -like '== *') { if ($sez) { "{0,4}  {1}" -f $n, $sez.Substring(3) }; $sez = $l; $n = 0 } else { $n++ } }
