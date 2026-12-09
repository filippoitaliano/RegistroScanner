param([Parameter(Mandatory = $true)][string]$OutDir)
# Inventario in sola lettura delle cartelle che potrebbero essere residui di programmi non più installati.
# Prove di "installato" raccolte a runtime: voci di disinstallazione, pacchetti Appx, servizi, driver, processi,
# attività pianificate, avvio automatico, collegamenti validi nel menu Start, manifest Steam ed Epic.
# Scrive in $OutDir: residui-cartelle.csv e residui-collegamenti.csv (separatore ;). Non modifica nulla.
$ErrorActionPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force $OutDir | Out-Null

function Norm([string]$s) {
  if (-not $s) { return '' }
  $s = $s.ToLowerInvariant() -replace '[^a-z0-9]', ''
  return $s
}
function NormPath([string]$p) {
  if (-not $p) { return $null }
  $p = $p.Trim().Trim('"')
  $p = [Environment]::ExpandEnvironmentVariables($p)
  if ($p -match '^"([^"]+)"') { $p = $matches[1] }
  if ($p -match '^([A-Za-z]:\\.*?\.(exe|dll|ico|msi|bat|cmd|sys))(\s|,|$)') { $p = $matches[1] }
  $p = $p -replace '/', '\'
  $p = $p -replace ',-?\d+$', ''
  if ($p -notmatch '^[A-Za-z]:\\') { return $null }
  return $p.TrimEnd('\').ToLowerInvariant()
}

# ---------------------------------------------------------------- prove di programmi installati
$names = New-Object System.Collections.Generic.HashSet[string]
$paths = New-Object System.Collections.Generic.HashSet[string]
$exactNames = New-Object System.Collections.Generic.HashSet[string]
$prefixWords = New-Object System.Collections.Generic.HashSet[string]
function AddName($s) {
  $n = Norm $s; if ($n.Length -ge 2) { [void]$exactNames.Add($n) }; if ($n.Length -ge 3) { [void]$names.Add($n) }
  if ($s) { foreach ($w in ($s -split '[^A-Za-z0-9]+')) { $x = Norm $w; if ($x.Length -ge 3) { [void]$exactNames.Add($x) }; if ($x.Length -ge 5) { [void]$prefixWords.Add($x) } } }
}
function AddPath($p) {
  $n = NormPath $p
  if (-not $n) { return }
  if ($n -match '\.[a-z0-9]{2,4}$') { $n = Split-Path $n -Parent }
  if ($n -and $n.Length -gt 3) { [void]$paths.Add($n) }
}

$unRoots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
$installed = 0
foreach ($r in $unRoots) {
  foreach ($k in (Get-ChildItem $r)) {
    $v = Get-ItemProperty $k.PSPath
    if (-not $v.DisplayName) { continue }
    $installed++
    AddName $v.DisplayName; AddName $v.Publisher; AddName $k.PSChildName
    AddPath $v.InstallLocation; AddPath $v.DisplayIcon; AddPath $v.UninstallString; AddPath $v.InstallSource
  }
}
foreach ($a in (Get-AppxPackage)) { AddName $a.Name; ($a.Name -split '\.') | ForEach-Object { if ($_.Length -ge 4) { AddName $_ } } }
foreach ($s in (Get-CimInstance Win32_Service)) { AddPath $s.PathName; AddName $s.Name; AddName $s.DisplayName }
foreach ($s in (Get-CimInstance Win32_SystemDriver)) { AddPath ($s.PathName -replace '^\\\?\?\\', '') }
foreach ($p in (Get-Process)) { if ($p.Path) { AddPath $p.Path; AddName $p.Name } }
foreach ($t in (Get-ScheduledTask)) { foreach ($a in $t.Actions) { AddPath $a.Execute } }
foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
  $v = Get-ItemProperty $k; if ($v) { $v.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { AddPath $_.Value; AddName $_.Name } }
}
$shStart = New-Object -ComObject WScript.Shell
foreach ($r in @([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('CommonPrograms'))) {
  foreach ($f in (Get-ChildItem -LiteralPath $r -Filter *.lnk -Recurse -Force)) {
    try { $t = $shStart.CreateShortcut($f.FullName).TargetPath } catch { continue }
    if ($t -and (Test-Path -LiteralPath $t)) { AddName $f.BaseName; AddName (Split-Path $f.DirectoryName -Leaf); AddPath $t }
  }
}
# Chiavi software dei produttori (HKCU/HKLM\Software): segnale debole, usato solo come "nome noto"
$vendorKeys = New-Object System.Collections.Generic.HashSet[string]
foreach ($k in 'HKCU:\Software', 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') { Get-ChildItem $k | ForEach-Object { $n = Norm $_.PSChildName; if ($n.Length -ge 3) { [void]$vendorKeys.Add($n) } } }

# Librerie Steam: giochi con manifest
$steamInstalled = New-Object System.Collections.Generic.HashSet[string]
$steamLibs = @()
$steamPath = (Get-ItemProperty 'HKCU:\Software\Valve\Steam').SteamPath
if ($steamPath) {
  $steamPath = $steamPath -replace '/', '\'
  $steamLibs += $steamPath
  $vdf = Join-Path $steamPath 'steamapps\libraryfolders.vdf'
  if (Test-Path $vdf) { Select-String -Path $vdf -Pattern '"path"\s+"([^"]+)"' | ForEach-Object { $steamLibs += ($_.Matches[0].Groups[1].Value -replace '\\\\', '\') } }
  $steamLibs = $steamLibs | ForEach-Object { $_.TrimEnd('') } | Sort-Object { $_.ToLowerInvariant() } -Unique
  foreach ($l in $steamLibs) {
    Get-ChildItem (Join-Path $l 'steamapps\appmanifest_*.acf') | ForEach-Object {
      $m = Select-String -Path $_.FullName -Pattern '"installdir"\s+"([^"]+)"'
      if ($m) { [void]$steamInstalled.Add((Join-Path $l ('steamapps\common\' + $m.Matches[0].Groups[1].Value)).ToLowerInvariant()) }
    }
  }
}
# Epic: manifest
foreach ($f in (Get-ChildItem "$env:ProgramData\Epic\EpicGamesLauncher\Data\Manifests\*.item")) {
  try { $j = Get-Content $f.FullName -Raw | ConvertFrom-Json; AddPath $j.InstallLocation; AddName $j.DisplayName } catch {}
}

$nameList = @($names)
function NameMatch([string]$folder) {
  $n = Norm $folder
  if ($n.Length -lt 2) { return $null }
  if ($exactNames.Contains($n)) { return $n }
  foreach ($w in $prefixWords) { if ($n.StartsWith($w)) { return $w } }
  if ($n.Length -lt 3) { return $null }
  foreach ($x in $nameList) {
    if ($x -eq $n) { return $x }
    if ($n.Length -ge 4 -and $x.Contains($n)) { return $x }
    if ($x.Length -ge 5 -and $n.Contains($x)) { return $x }
  }
  return $null
}
function PathMatch([string]$dir) {
  $d = $dir.TrimEnd('\').ToLowerInvariant()
  foreach ($p in $paths) {
    if ($p -eq $d -or $p.StartsWith($d + '\') -or $d.StartsWith($p + '\')) { return $p }
  }
  return $null
}

# ---------------------------------------------------------------- cartelle di sistema da non considerare
$sys = @{}
$sysNames = @(
 'Common Files','Internet Explorer','Windows Defender','Windows Defender Advanced Threat Protection','Windows Mail','Windows Media Player','Windows Multimedia Platform','Windows NT','Windows Photo Viewer','Windows Portable Devices','Windows Security','Windows Sidebar','WindowsApps','WindowsPowerShell','ModifiableWindowsApps','Reference Assemblies','MSBuild','dotnet','PackageManagement','Uninstall Information','Microsoft.NET','Microsoft','Microsoft Update Health Tools','Windows Kits','Microsoft SDKs','Microsoft Visual Studio','Microsoft Office','Microsoft OneDrive','IIS','IIS Express','Application Verifier','Windows App Certification Kit','Microsoft Analysis Services','Microsoft SQL Server','Microsoft Web Tools','Package Cache','Packages','regid.1991-06.com.microsoft','ssh','USOPrivate','USOShared','SoftwareDistribution','Comms','Desktop','Documents','Start Menu','Templates','Application Data','Temp','ConnectedDevicesPlatform','D3DSCache','PlaceholderTileLogoFolder','Publishers','VirtualStore','CrashDumps','History','Programs','Windows','WinGet','IsolatedStorage','assembly','Diagnosis','DeviceSync','Intel','NVIDIA','NVIDIA Corporation','AMD','Realtek','GameInput','Microsoft Corporation','Windows Media Player','Windows Mail','Windows Photo Viewer','SystemTemp','fontcache','Fonts','Low','Microsoft Help','CrashReportClient','Media Center Programs','Accessories','Administrative Tools','Maintenance','Startup','System Tools','Accessibility','Windows PowerShell','Windows Tools','pip','npm','npm-cache','node-gyp','NuGet','PeerDistRepub','ToastNotificationManagerCompat','VoiceAccess','ServiceHub','IdentityNexusIntegration','SquirrelTemp','CrashRpt','CEF','ms-playwright','github-copilot','AzureFunctionsTools','Sentry','zig'
)
foreach ($s in $sysNames) { $sys[$s.ToLowerInvariant()] = $true }
$outLeaf = (Split-Path $OutDir -Leaf).ToLowerInvariant()
function IsSystem([string]$name) {
  $l = $name.ToLowerInvariant()
  if ($l -eq $outLeaf) { return $true }
  if ($sys.ContainsKey($l)) { return $true }
  if ($l -like 'microsoft*' -or $l -like 'windows*' -or $l -like '{*}' -or $l -like '$*') { return $true }
  return $false
}

# ---------------------------------------------------------------- misura di una cartella
function Measure-Dir([string]$d) {
  $files = 0; $bytes = [int64]0; $exe = 0; $last = [datetime]::MinValue
  try {
    foreach ($f in [System.IO.Directory]::EnumerateFiles($d, '*', [System.IO.SearchOption]::AllDirectories)) {
      try {
        $fi = New-Object System.IO.FileInfo $f
        $files++; $bytes += $fi.Length
        if ($fi.LastWriteTime -gt $last) { $last = $fi.LastWriteTime }
        if ($fi.Extension -in '.exe', '.dll', '.sys') { $exe++ }
      } catch {}
      if ($files -gt 200000) { break }
    }
  } catch { return @{ Files = -1; MB = -1; Exe = -1; Last = $null; Denied = $true } }
  return @{ Files = $files; MB = [math]::Round($bytes / 1MB, 1); Exe = $exe; Last = $(if ($last -eq [datetime]::MinValue) { $null } else { $last }); Denied = $false }
}

$rows = New-Object System.Collections.Generic.List[object]
function Consider([string]$area, [string]$dir) {
  $name = Split-Path $dir -Leaf
  $item = Get-Item -LiteralPath $dir -Force
  if (-not $item) { return }
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
  if (IsSystem $name) { return }
  $pm = PathMatch $dir
  $nm = NameMatch $name
  if ($pm) { return }  # cartella di un programma presente: il suo contenuto gli appartiene
  if ($nm) { return }  # nome di un programma o produttore presente
  $why = 'nessun programma installato, servizio, pacchetto o processo corrisponde'
  if ($vendorKeys.Contains((Norm $name))) { $why += '; esiste una chiave omonima nel registro (Software\' + $name + ')' }
  Add-Row $area $dir $why
}
function Add-Row($area, $dir, $why, $m = $null) {
  if (-not $m) { $m = Measure-Dir $dir }
  $state =
    if ($m.Denied) { 'Non leggibile' }
    elseif ($m.Files -eq 0) { 'Vuota' }
    elseif ($m.Exe -gt 0) { 'Da verificare (contiene eseguibili: forse programma portatile)' }
    else { 'Residuo probabile (solo dati, log, impostazioni)' }
  $rows.Add([pscustomobject]@{
    Stato = $state; Area = $area; Cartella = $dir; MB = $m.MB; File = $m.Files; Eseguibili = $m.Exe
    UltimaModifica = $(if ($m.Last) { $m.Last.ToString('yyyy-MM-dd') } else { '' }); Motivo = $why
    Attenzione = $(if ($area -match 'LocalLow|Giochi salvati|My Games|Roaming') { 'può contenere salvataggi o impostazioni personali' } else { '' })
  })
}

# ---------------------------------------------------------------- aree
$pf = $env:ProgramW6432; $pf86 = ${env:ProgramFiles(x86)}
$areas = @(
  @{ A = 'Program Files'; P = $pf },
  @{ A = 'Program Files (x86)'; P = $pf86 },
  @{ A = 'ProgramData'; P = $env:ProgramData },
  @{ A = 'AppData\Local'; P = $env:LOCALAPPDATA },
  @{ A = 'AppData\LocalLow'; P = (Join-Path $env:USERPROFILE 'AppData\LocalLow') },
  @{ A = 'AppData\Roaming'; P = $env:APPDATA },
  @{ A = 'Local\Programs'; P = (Join-Path $env:LOCALAPPDATA 'Programs') },
  @{ A = 'Documenti\My Games'; P = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'My Games') },
  @{ A = 'Giochi salvati'; P = (Join-Path $env:USERPROFILE 'Saved Games') }
)
foreach ($ar in $areas) {
  if (-not $ar.P -or -not (Test-Path -LiteralPath $ar.P)) { continue }
  foreach ($d in (Get-ChildItem -LiteralPath $ar.P -Directory -Force)) { Consider $ar.A $d.FullName }
}
# radici delle unità fisse
$rootSkip = 'windows','users','program files','program files (x86)','programdata','$recycle.bin','system volume information','perflogs','recovery','$windows.~ws','$windows.~bt','$winreagent','onedrivetemp','msocache','config.msi','documents and settings','boot','efi','$sysreset','inetpub','xboxgames','windowsapps','wpsystem','modifiablewindowsapps','program files (arm)'
foreach ($drv in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) {
  $root = $drv.DeviceID + '\'
  foreach ($d in (Get-ChildItem -LiteralPath $root -Directory -Force)) {
    if ($rootSkip -contains $d.Name.ToLowerInvariant()) { continue }
    if ($d.Attributes -band [IO.FileAttributes]::Hidden -and $d.Attributes -band [IO.FileAttributes]::System) { continue }
    Consider ('Radice ' + $drv.DeviceID) $d.FullName
  }
}
# Steam: cartelle in steamapps\common senza manifest
foreach ($l in $steamLibs) {
  $common = Join-Path $l 'steamapps\common'
  foreach ($d in (Get-ChildItem -LiteralPath $common -Directory -Force)) {
    if (-not $steamInstalled.Contains($d.FullName.ToLowerInvariant())) {
      if ($d.Name -match '^(Steamworks Shared|Steam Controller Configs|SteamVR)$') { continue }
      Add-Row 'Steam (libreria)' $d.FullName 'cartella di gioco senza manifest Steam: il gioco non risulta installato'
    }
  }
}

# ---------------------------------------------------------------- collegamenti rotti e cartelle vuote nel menu Start / Desktop
$sh = New-Object -ComObject WScript.Shell
$lnkRows = New-Object System.Collections.Generic.List[object]
$lnkRoots = @([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('CommonPrograms'), [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonDesktopDirectory'))
foreach ($r in $lnkRoots) {
  foreach ($f in (Get-ChildItem -LiteralPath $r -Filter *.lnk -Recurse -Force)) {
    try { $t = $sh.CreateShortcut($f.FullName).TargetPath } catch { continue }
    if ($t -and $t -match '^[A-Za-z]:\\' -and -not (Test-Path -LiteralPath $t)) {
      $lnkRows.Add([pscustomobject]@{ Collegamento = $f.FullName; Destinazione = $t })
    }
  }
  foreach ($d in (Get-ChildItem -LiteralPath $r -Directory -Recurse -Force)) {
    if ($d.Name.ToLowerInvariant() -eq $outLeaf) { continue }
    if (-not (Get-ChildItem -LiteralPath $d.FullName -Force | Select-Object -First 1)) { $lnkRows.Add([pscustomobject]@{ Collegamento = $d.FullName; Destinazione = '(cartella vuota)' }) }
  }
}

# ---------------------------------------------------------------- output
$rows = $rows | Sort-Object Stato, @{ E = 'MB'; Descending = $true }
$rows | Export-Csv -Path (Join-Path $OutDir 'residui-cartelle.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'
$lnkRows | Export-Csv -Path (Join-Path $OutDir 'residui-collegamenti.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'
"Programmi installati considerati: $installed; percorsi noti: $($paths.Count); nomi noti: $($names.Count); librerie Steam: $($steamLibs.Count)"
"Cartelle candidate: $($rows.Count); collegamenti rotti o cartelle vuote nel menu Start/Desktop: $($lnkRows.Count)"
