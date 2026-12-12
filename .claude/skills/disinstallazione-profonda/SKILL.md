---
name: disinstallazione-profonda
description: Disinstalla completamente un programma Windows e tutto ciò che si porta dietro (launcher, servizi, driver e anti-cheat, attività pianificate, avvio automatico, cartelle, chiavi di registro, regole firewall). Inventaria il sistema prima, guida la disinstallazione ufficiale, verifica dopo l'eventuale riavvio e pulisce i residui di disco e registro con RegistroScanner. Usala quando l'utente vuole rimuovere a fondo un'app, un gioco o un'intera famiglia di programmi.
---

# Disinstallazione profonda di un programma

Obiettivo: rimuovere il programma indicato dall'utente e **tutto ciò che appartiene solo a lui**, lasciando intatto il resto del sistema. Si procede in quattro momenti: inventario prima, disinstallazione ufficiale, verifica (dopo il riavvio se serve), pulizia dei residui.

Script usati:
- `.claude/skills/disinstallazione-profonda/scripts/inventario-app.ps1 -Pattern <regex> -Out <file>`: inventario in sola lettura di processi, servizi, driver, voci di disinstallazione, Appx, attività pianificate, avvio automatico, chiavi Software, protocolli, regole firewall, cartelle (aree note, radici delle unità, librerie Steam) e collegamenti.
- Gli script della skill `pulizia-residui`: `cestino.ps1` e `registro-incrocio.ps1`. Per l'eliminazione dal registro segui la sezione "Eliminazione con RegistroScanner" di `.claude/skills/pulizia-residui/SKILL.md`.

Regole: sola lettura finché l'utente non conferma; file solo nel Cestino; registro solo con RegistroScanner e backup, con scansioni e verifiche lanciate da `run_in_terminal` (vedi "Registro vero e copia dell'app" nella skill `pulizia-residui`): le chiavi HKCU dell'inventario vanno ricontrollate da lì prima di dichiararle presenti o sparite; output in una cartella di lavoro sul Desktop, mai nel repository (regola 13 del README). Non serve PC Manager o un altro ottimizzatore.

## 1. Capire cosa va rimosso

1. Chiedi all'utente cosa vuole disinstallare e se ci sono dati da tenere: configurazioni, salvataggi locali, replay.
2. Individua la **famiglia**: launcher, client, servizi di aggiornamento, anti-cheat o driver, app compagne. Esempio: un gioco online può portare con sé il proprio launcher e un driver anti-cheat in modalità kernel.
3. Componi un `-Pattern` con i nomi distintivi: programma, produttore, nomi di eseguibili, servizi e driver. Usa `\b` per le sigle brevi. Evita parole generiche che pescherebbero altri programmi.
4. **Avvisa delle dipendenze condivise.** Se un altro programma installato usa lo stesso launcher, o un'app compagna esiste solo per quel gioco, dillo all'utente e lascia decidere a lui se includerlo.

## 2. Inventario prima

1. Esegui `inventario-app.ps1 -Pattern <regex> -Out <cartella>\inventario-prima.txt`.
2. Esegui anche la scansione del registro da `run_in_terminal`: `RegistroScanner.exe --scan-csv <cartella>\scan-prima.csv --summary <cartella>\scan-prima.txt`.
3. Presenta all'utente cosa hai trovato, per sezione: processi attivi, servizi e driver con il loro avvio, voci di disinstallazione con `UninstallString`, cartelle con dimensione, chiavi, regole firewall.
4. Elimina i falsi positivi del pattern: righe che appartengono ad altri programmi. Se serve, restringi il pattern e riesegui.

## 3. Disinstallazione guidata

Procedi un passo alla volta e aspetta che l'utente confermi ogni passo.

1. **Chiudere i processi.** Si chiudono dal programma stesso (icona nell'area di notifica → Esci) o da Gestione attività.
2. **Disinstallare con il programma di disinstallazione ufficiale**, in quest'ordine:
   - i giochi e i client;
   - il launcher;
   - per ultimi i servizi, i driver e gli anti-cheat. Sono quelli che spesso chiedono il riavvio.
   Si usa Impostazioni → App → App installate, oppure l'`UninstallString` dell'inventario. Non cancellare cartelle di programmi ancora installati: si rompe il programma di disinstallazione.
3. Se un programma non compare in Impostazioni ma ha ancora servizi o driver, controlla con l'inventario che cosa resta prima di decidere.
4. **Riavvio.** Serve se sono stati rimossi driver o servizi in modalità kernel, se il disinstallatore lo chiede, o se un processo o una cartella restano bloccati. Succede spesso con le app dello Store disinstallate mentre erano in esecuzione. Nel dubbio, riavviare.

Varianti utili:
- **Tenere il programma e togliere solo dati, modelli o configurazioni:** l'inventario serve a separare la cartella del programma dalle altre. Solo le altre vanno nel Cestino.
- **Aggiornare invece di rimuovere:** `winget list --id <id>` mostra se c'è una versione nuova, `winget upgrade --id <id> --exact` la installa. Se dopo l'installazione l'installer avvia il programma, chiudilo e controlla che l'avvio automatico non sia cambiato.

## 4. Verifica

1. Esegui di nuovo l'inventario: `inventario-dopo.txt`, oppure `inventario-post-riavvio.txt` se c'è stato un riavvio.
2. Confronta con l'inventario iniziale:
   - processi, servizi, driver, attività e avvio automatico devono essere spariti;
   - se un driver resta registrato ma non caricato, di solito sparisce con il riavvio;
   - le voci di disinstallazione rimaste vanno rimosse dal programma o segnalate.
3. Quello che resta sono **residui**: cartelle, chiavi Software, protocolli, regole firewall, collegamenti.

## 5. Pulizia dei residui

1. **Cartelle.** Elenca le cartelle rimaste dell'inventario, con dimensione e contenuto. Segnala quelle che possono contenere dati che l'utente vuole tenere. Dopo la conferma, spostale nel Cestino con `cestino.ps1`. Quelle con codice 120 le elimina l'utente come amministratore.
2. **Registro.**
   - Rifai la scansione con RegistroScanner da riga di comando, lanciata da `run_in_terminal`.
   - Esegui `registro-incrocio.ps1`: `-Percorsi` è il log del Cestino; `-Termini` sono i nomi distintivi del pattern (uno per voce, senza regex).
   - Confronta con `scan-prima.csv`: le righe nuove nei gruppi "programmi disinstallati" e "regole di giochi e app rimossi" sono quasi sempre di questo programma.
   - Proponi l'elenco all'utente e, dopo la conferma, elimina come descritto nella skill `pulizia-residui`. Come termine di ricerca va bene spesso un nome distintivo del programma, ma controllalo prima nel CSV.
3. **Chiavi rimaste fuori.** Alcune chiavi trovate dall'inventario potrebbero non comparire in RegistroScanner, oppure comparire come "Non toccare". Se appartengono a un produttore che ha ancora altri programmi installati, lasciale e spiega il motivo. Se sono davvero orfane, segui "Voci che l'app non elimina" nella skill `pulizia-residui`.

## 6. Chiusura

- Riesegui l'inventario e la scansione. Entrambi non devono trovare più nulla del programma, a parte quanto l'utente ha scelto di tenere.
- Scrivi un breve report nella cartella di lavoro. Indica cosa è stato rimosso, cosa è rimasto e perché, dove sono i backup `.reg` e cosa c'è nel Cestino.
- Se sono state eliminate regole firewall, ricorda il riavvio. Ricorda anche di svuotare il Cestino dopo qualche giorno.
