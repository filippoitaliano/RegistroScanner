param(
  [Parameter(Mandatory = $true)][string]$Scan,      # CSV di: RegistroScanner.exe --scan-csv <file>
  [Parameter(Mandatory = $true)][string]$OutDir,
  [string]$Percorsi,                                 # file: cartelle rimosse, una per riga (es. le righe CESTINO di cestino.ps1)
  [string[]]$Termini = @(),                          # nomi distintivi (programma, produttore, eseguibile) da cercare nelle righe
  [string[]]$Escludi = @()                           # righe da scartare se contengono uno di questi testi (falsi positivi noti)
)
# Incrocia la scansione del registro con cio' che e' stato rimosso. Sola lettura.
# Produce:
#   collegate.csv   righe collegate ai percorsi o ai termini, con la prova usata
#   ricerche.txt    piano di ricerche per l'interfaccia di RegistroScanner: ogni ricerca mostra SOLO righe collegate,
#                   con il numero di righe visibili atteso; insieme coprono tutte le righe eliminabili collegate.
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $OutDir | Out-Null
$all = Import-Csv -LiteralPath $Scan
$removed = @()
if ($Percorsi) {
  $removed = Get-Content -LiteralPath $Percorsi -Encoding UTF8 | ForEach-Object {
    $x = $_.Trim(); if ($x -match "`t") { $x = ($x -split "`t")[-1] }   # accetta anche il log di cestino.ps1
    if ($x -and -not $x.StartsWith('#') -and $x -match '^[A-Za-z]:\\') { $x.TrimEnd('\').ToLowerInvariant() }
  }
}

# Campi su cui cerca anche l'interfaccia (Destinazione approssima chiave e nome del valore).
function Txt($r) { $r.'Chiave/Regola' + '|' + $r.Voce + '|' + $r.Dettaglio + '|' + $r.Gruppo + '|' + $r.'Cartella rimossa' + '|' + $r.Destinazione }
function K($r) { $r.Destinazione + '#' + $r.'Chiave/Regola' + '#' + $r.Voce + '#' + $r.Dettaglio }
function Has([string]$s, [string]$t) { $s.IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0 }

$hit = New-Object System.Collections.Generic.List[object]
foreach ($r in $all) {
  $txt = Txt $r
  if (@($Escludi | Where-Object { Has $txt $_ }).Count) { continue }
  $prova = $null
  foreach ($p in $removed) { if (Has $txt $p) { $prova = 'percorso rimosso'; break } }
  if (-not $prova) { foreach ($t in $Termini) { if (Has $txt $t) { $prova = "nome: $t"; break } } }
  if ($prova) { $r | Add-Member -NotePropertyName Prova -NotePropertyValue $prova -Force; $hit.Add($r) }
}
$hit | Export-Csv -LiteralPath (Join-Path $OutDir 'collegate.csv') -NoTypeInformation -Encoding UTF8

$del = @($hit | Where-Object { $_.Eliminabile -eq 'Sì' })
"Righe collegate: $($hit.Count)  eliminabili: $($del.Count)  (HKCU $(@($del | ? { $_.Destinazione -like 'HKCU*' }).Count), HKLM $(@($del | ? { $_.Destinazione -like 'HKLM*' }).Count))"
$hit | Group-Object Livello, Eliminabile | ForEach-Object { "  $($_.Count)`t$($_.Name)" }
"Per gruppo (eliminabili):"
$del | Group-Object Gruppo | Sort-Object Count -Descending | ForEach-Object { "  $($_.Count)`t$($_.Name)" }

# Piano di ricerche: termini candidati = termini dati + nomi di cartella dei percorsi rimossi.
$target = @{}; foreach ($r in $del) { $target[(K $r)] = $true }
$cand = New-Object System.Collections.Generic.List[string]
foreach ($t in $Termini) { if ($t.Length -ge 3) { $cand.Add($t) } }
foreach ($p in $removed) { $leaf = Split-Path $p -Leaf; if ($leaf.Length -ge 4) { $cand.Add($leaf) } }
$cand = $cand | Sort-Object -Unique
$ok = New-Object System.Collections.Generic.List[object]
$scarti = New-Object System.Collections.Generic.List[string]
foreach ($t in $cand) {
  $vis = @($all | Where-Object { Has (Txt $_) $t })
  if ($vis.Count -eq 0) { continue }
  $eliminabili = @($vis | Where-Object { $_.Eliminabile -eq 'Sì' })
  $estranee = @($eliminabili | Where-Object { -not $target.ContainsKey((K $_)) })
  if ($estranee.Count) { $scarti.Add("'$t': $($estranee.Count) righe eliminabili non collegate, es. $($estranee[0].Voce) | $($estranee[0].Dettaglio)"); continue }
  $ok.Add([pscustomobject]@{ Termine = $t; Visibili = $vis.Count; Righe = $eliminabili })
}
$cover = @{}; $piano = New-Object System.Collections.Generic.List[string]; $tot = 0
while ($true) {
  $best = $null; $bn = 0
  foreach ($o in $ok) { $n = @($o.Righe | Where-Object { -not $cover.ContainsKey((K $_)) }).Count; if ($n -gt $bn) { $best = $o; $bn = $n } }
  if (-not $best) { break }
  foreach ($r in $best.Righe) { $cover[(K $r)] = $true }
  $tot += $bn
  $piano.Add(("{0}`tvisibili {1}`tselezionabili {2}`tnuove {3}`ttotale {4}" -f $best.Termine, $best.Visibili, @($best.Righe).Count, $bn, $tot))
}
$mancanti = @($del | Where-Object { -not $cover.ContainsKey((K $_)) })
$righe = @('# Ricerche per RegistroScanner: scrivi il termine in Cerca, controlla "Visibili", premi Seleziona visibili.') + $piano
if ($mancanti.Count) { $righe += '# Righe non coperte da nessuna ricerca sicura: aggiungere un termine piu specifico'; $righe += ($mancanti | ForEach-Object { "MANCANTE`t$($_.Voce)`t$($_.Destinazione)" }) }
if ($scarti.Count) { $righe += '# Termini scartati perche mostrerebbero anche righe non collegate'; $righe += $scarti }
$righe | Out-File -LiteralPath (Join-Path $OutDir 'ricerche.txt') -Encoding utf8
"Piano: $($piano.Count) ricerche, coperte $tot di $($del.Count); mancanti $($mancanti.Count); termini scartati $($scarti.Count). Dettagli in ricerche.txt"
