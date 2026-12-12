---
name: pulizia-residui
description: Trova e rimuove i residui di programmi non più installati su Windows. Inventaria le cartelle orfane del file system e fa la scansione del registro con RegistroScanner, incrocia i due risultati, propone una pulizia verificata e guida l'utente nell'eseguirla (Cestino per le cartelle, RegistroScanner con backup per il registro). Usala quando l'utente chiede di fare pulizia, cercare avanzi di vecchie installazioni o liberare spazio da programmi rimossi.
---

# Pulizia dei residui di programmi rimossi

Obiettivo: togliere dal disco e dal registro ciò che resta di programmi che **non sono più installati**, senza toccare nulla che appartenga a un programma presente o ai dati personali dell'utente. Tutto ciò che viene rimosso deve restare recuperabile: Cestino per i file, backup `.reg` per il registro.

Script di questa skill (in `.claude/skills/pulizia-residui/scripts/`, PowerShell 5.1):

| Script | Cosa fa |
|---|---|
| `residui.ps1 -OutDir <dir>` | Inventario in sola lettura delle cartelle senza programma installato. Scrive `residui-cartelle.csv` e `residui-collegamenti.csv`. |
| `cestino.ps1 -Elenco <file> -Log <file>` | Sposta nel Cestino i percorsi elencati, senza finestre. Rifiuta radici di unità e cartelle di sistema o del profilo. |
| `registro-incrocio.ps1 -Scan <csv> -OutDir <dir> [-Percorsi <file>] [-Termini ...] [-Escludi ...]` | Incrocia la scansione di RegistroScanner con ciò che è stato rimosso e prepara le ricerche da fare nell'interfaccia. |

RegistroScanner: `RegistroScanner.exe` nella radice del repository (si compila con `RegistroScanner\build.cmd`). Da riga di comando: `RegistroScanner.exe --scan-csv <file> --summary <file>`, in sola lettura.

**Registro vero e copia dell'app.** Se la sessione gira nell'app desktop di Claude, i processi che avvia dalla sua shell vedono una copia privata di `HKCU`, e le loro modifiche restano lì. Per questo ogni scansione e ogni verifica del registro passa da `run_in_terminal`, che gira fuori dall'app, con una riga letterale come `Start-Process <repo>\RegistroScanner.exe -ArgumentList '--scan-csv <cartella>\scan.csv --summary <cartella>\sum.txt' -Wait`. Le modifiche al registro le fanno l'utente con RegistroScanner aperto da lui, oppure `reg` lanciato da `run_in_terminal`. Gli script `.ps1` restano nella shell della sessione: leggono file e cartelle, che sono quelli veri.

## Regole che valgono sempre

- **Sola lettura finché l'utente non conferma.** Prima si mostra l'elenco, poi si agisce solo su ciò che ha approvato.
- **Mai eliminazione definitiva dei file:** solo Cestino. Suggerisci di svuotarlo dopo qualche giorno di uso normale.
- **Output fuori dal repository.** CSV, inventari, log e report vanno in una cartella di lavoro sul Desktop (ad esempio `Desktop\inventario-residui`), mai nel repo: lo vieta la regola 13 del README.
- **Il nome non basta come prova.** Una cartella è un residuo solo se nessun programma installato, servizio, driver, processo, pacchetto, collegamento valido o manifest Steam/Epic le corrisponde. `residui.ps1` raccoglie queste prove; il resto lo verifichi tu a mano.
- Non usare PC Manager o altri ottimizzatori: in questa procedura non aggiungono nulla.

## 1. Inventario delle cartelle

1. Esegui `residui.ps1 -OutDir <Desktop>\inventario-residui`. Impiega qualche minuto.
2. Leggi `residui-cartelle.csv`. Lo `Stato` distingue: *Residuo probabile* (solo dati), *Da verificare* (contiene eseguibili, forse un programma portatile), *Vuota*, *Non leggibile*.
3. **Verifica ogni candidata a mano.** Sono falsi positivi tipici:
   - dati di un programma installato con un nome diverso (es. la cartella dati di un launcher che si chiama come il produttore);
   - salvataggi di giochi ancora installati;
   - componenti di un'app compagna ancora installata (runtime Electron, updater);
   - cartelle di Visual Studio, driver o periferiche con nomi brevi o sigle;
   - programmi portatili che l'utente usa.
   Controlla con le voci di disinstallazione, i processi, i servizi e il contenuto della cartella. Se il dubbio resta, la cartella va nella sezione "da non toccare".
4. Leggi anche `residui-collegamenti.csv`: collegamenti rotti e cartelle vuote nel menu Start e sul Desktop.

## 2. Proposta all'utente

Presenta un report raggruppato, con dimensione e prova per ogni voce:

1. giochi Steam disinstallati (cartelle in `steamapps\common` senza manifest);
2. dati di giochi rimossi (avvisa: possono contenere salvataggi; chiedi se sono su cloud);
3. programmi disinstallati;
4. driver e anti-cheat orfani;
5. falsi positivi verificati, da non toccare, ciascuno con il motivo;
6. collegamenti rotti.

Scrivi il report anche in `inventario-residui.md` nella cartella di lavoro. Chiedi con `AskUserQuestion` quali gruppi rimuovere. I salvataggi si rimuovono solo dopo un sì esplicito.

## 3. Rimozione delle cartelle

1. Scrivi i percorsi approvati, uno per riga, in un file di elenco nella cartella di lavoro.
2. Esegui `cestino.ps1 -Elenco <file> -Log <cartella>\esito-cestino.txt`.
3. Esiti: `CESTINO` fatto; `ASSENTE` già sparita; `NON SPOSTATA (codice 120)` serve l'amministratore, quindi l'utente la elimina da Esplora file; `RIFIUTATA` percorso protetto, da rivedere.
4. Riesegui `residui.ps1` per verificare e riporta ciò che resta.

## 4. Registro

1. Esegui la scansione da `run_in_terminal`, senza elevazione, come descritto in "Registro vero e copia dell'app".
2. Esegui `registro-incrocio.ps1` con:
   - `-Percorsi`: il log del Cestino, che contiene le righe `CESTINO`;
   - `-Termini`: nomi distintivi dei programmi rimossi (nome del programma, produttore, eseguibile). Evita termini generici o troppo corti.
   - `-Escludi`: testi dei falsi positivi verificati, per esempio il nome di un programma ancora installato.
3. Controlla `collegate.csv`. Per ogni programma collegato verifica che non sia installato: voci di disinstallazione, Appx, cartelle. Le righe "Non toccare" restano fuori.
4. Presenta all'utente il conteggio per gruppo e livello, separando HKCU e HKLM. Segnala che le chiavi dei produttori contengono impostazioni salvate. Chiedi conferma.
5. Elimina seguendo [Eliminazione con RegistroScanner](#eliminazione-con-registroscanner).

## 5. Chiusura

- Aggiorna il report con l'esito: cartelle nel Cestino, cartelle lasciate all'utente, voci di registro eliminate e percorso dei backup.
- Se sono state eliminate regole firewall, ricorda il riavvio: smettono di valere solo allora.
- Ricorda di svuotare il Cestino dopo qualche giorno.

## Eliminazione con RegistroScanner

Il registro si pulisce di norma dall'interfaccia di RegistroScanner, che fa backup, riverifica e log.

- **Chi agisce.** L'app la apre sempre l'utente, così lavora sul registro vero. Il modo più semplice è quasi sempre **una sola passata dell'utente con l'app aperta come amministratore**, guidata da ricerche e conteggi che gli prepari tu: un'app elevata non si può controllare da computer use (UIPI). Con l'app aperta dall'utente senza amministratore puoi agire tu da computer use, solo per HKCU. In background alcuni comandi non arrivano, per esempio la spunta di una singola riga, il filtro Livello o il pulsante finale della conferma: quei passi li fa l'utente.
- **Ricerche.** *Seleziona visibili* spunta solo le righe eliminabili visibili, e le spunte restano quando cambi ricerca. Prima di dare un termine, controlla nel CSV che trovi proprio le righe attese: la ricerca guarda il testo così com'è scritto, quindi un percorso può essere tutto attaccato e un eseguibile può avere i trattini bassi. `ricerche.txt` di `registro-incrocio.ps1` fa questo controllo per te. Dopo ogni ricerca confronta *Selezionate* con il totale atteso.
- **Righe "Meglio lasciare".** Vengono spuntate in blocco solo con il filtro Livello impostato su quel livello.
- **Conteggi diversi.** Da amministratore l'app legge più cose, quindi trova spesso qualche riga in più (tipicamente AppCompat). Se le righe in più sono poche e chiaramente dello stesso programma, dillo all'utente e procedi. Altrimenti fagli usare *Esporta CSV* senza perdere le spunte, confronta il file con la tua scansione e poi decidi.
- **Prima di Elimina svuota Cerca.** Le righe selezionate ma nascoste dal filtro non vengono eliminate.
- **Conferma.** *Elimina…* mostra conteggio, gruppi e percorso del backup. Il pulsante di default è *Annulla*, quindi il pulsante finale va premuto con il mouse.
- **Verifica.** Il log `backup-<data>.txt` in `Documenti\RegistroScanner` termina con `Eliminate: N  In parte  Saltate  Errori  Regole firewall in attesa`. Rifai la scansione da `run_in_terminal` e controlla che le righe non ci siano più; per una chiave singola basta `Test-Path` lanciato da lì.
- **Voci che l'app non elimina.** Sono le righe "Non toccare" o le chiavi che la scansione non mostra. Se hai verificato che sono orfane e l'utente le vuole togliere esplicitamente, la riserva è `reg export` seguito da `reg delete`, lanciati da `run_in_terminal` con il backup nella cartella di lavoro. Per HKLM dai all'utente un comando da lanciare in PowerShell come amministratore. Le cache interne di Windows per le app dello Store (`AppModel\StateRepository`) restano dove sono: le gestisce Windows.
