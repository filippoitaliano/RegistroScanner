param(
  [Parameter(Mandatory = $true)][string]$Elenco,  # file di testo: un percorso per riga; righe vuote e righe che iniziano con # ignorate
  [Parameter(Mandatory = $true)][string]$Log
)
# Sposta nel Cestino (mai eliminazione definitiva) i percorsi elencati, senza finestre di conferma o di errore.
# Esito per riga: CESTINO, ASSENTE, NON SPOSTATA (codice N), RIFIUTATA (percorso protetto).
# Il codice 120 indica di solito che serve l'amministratore: quelle cartelle le elimina l'utente da Esplora file.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Bin {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct SHFILEOPSTRUCT { public IntPtr hwnd; public uint wFunc; public string pFrom; public string pTo; public ushort fFlags; public bool fAnyOperationsAborted; public IntPtr hNameMappings; public string lpszProgressTitle; }
  [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int SHFileOperation(ref SHFILEOPSTRUCT op);
  // FO_DELETE con FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT
  public static int Recycle(string path) {
    var op = new SHFILEOPSTRUCT { wFunc = 3, pFrom = path + "\0\0", fFlags = 0x0040 | 0x0010 | 0x0400 | 0x0004 };
    int r = SHFileOperation(ref op);
    return op.fAnyOperationsAborted ? -1 : r;
  }
}
'@

# Percorsi che non vanno mai spostati in blocco, anche se finiscono nell'elenco per errore.
$protetti = @(
  $env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:ProgramData,
  $env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA, (Join-Path $env:USERPROFILE 'AppData\LocalLow'),
  (Join-Path $env:USERPROFILE 'AppData'), (Split-Path $env:USERPROFILE -Parent),
  [Environment]::GetFolderPath('MyDocuments'), [Environment]::GetFolderPath('Desktop'),
  [Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('CommonPrograms'),
  (Join-Path $env:USERPROFILE 'Saved Games'), (Join-Path $env:USERPROFILE 'Downloads')
) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\').ToLowerInvariant() }

function Rifiuta([string]$p) {
  $n = $p.TrimEnd('\').ToLowerInvariant()
  if ($n -notmatch '^[a-z]:\\.') { return 'non è un percorso assoluto sotto una unità' }
  if ($n -match '^[a-z]:$') { return 'radice di unità' }
  if ($protetti -contains $n) { return 'cartella di sistema o del profilo' }
  if ($n -match '\\steamapps\\common$|\\steamapps$') { return 'cartella della libreria Steam' }
  return $null
}

$out = New-Object System.Collections.Generic.List[string]
foreach ($riga in (Get-Content -LiteralPath $Elenco -Encoding UTF8)) {
  $t = $riga.Trim()
  if (-not $t -or $t.StartsWith('#')) { continue }
  $motivo = Rifiuta $t
  if ($motivo) { $out.Add("RIFIUTATA ($motivo)`t$t"); continue }
  if (-not (Test-Path -LiteralPath $t)) { $out.Add("ASSENTE`t$t"); continue }
  $rc = [Bin]::Recycle($t)
  if (Test-Path -LiteralPath $t) { $out.Add("NON SPOSTATA (codice $rc)`t$t") } else { $out.Add("CESTINO`t$t") }
}
$out | Out-File -FilePath $Log -Encoding utf8
$out
