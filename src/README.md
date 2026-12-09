# File della directory `src/`

Questa directory contiene il policy engine e il programma da riga di comando usato per leggere, validare e mostrare una policy. Il codice attuale non applica ancora namespaces, Landlock, Seccomp, capabilities o SELinux: la loro orchestrazione appartiene a una fase successiva.

## `main.c`

È il punto di ingresso del programma. Riceve il percorso di una policy, chiama il parser, mostra i valori ottenuti, chiama il validatore e termina con un codice che indica se la policy è valida. Non avvia un'applicazione e non applica restrizioni al processo.

## `policy.h`

Definisce i tipi condivisi dal policy engine: enumerazioni per le opzioni, strutture per i gruppi di impostazioni e la struttura `Policy` che contiene il risultato del parsing. Dichiara inoltre le funzioni pubbliche di parsing, validazione e liberazione della memoria.

Le stringhe e gli array contenuti in `Policy` possono essere allocati dinamicamente. La loro gestione è condivisa tra `policy_parser.c` e `policy_free.c`.

## `policy_parser.c`

Legge il documento YAML con libyaml e traduce le chiavi riconosciute nei campi tipizzati di `Policy`. Tiene traccia della sezione corrente, converte i valori enumerati e aggiunge gli elementi delle liste agli array dinamici.

Il parser rifiuta molte chiavi e forme non ammesse e libera la struttura parziale quando il parsing fallisce. Non applica la policy. Restano da definire e verificare in modo completo aspetti come chiavi duplicate e documenti YAML multipli.

## `policy_validator.c`

Controlla i campi, gli array, alcune contraddizioni, i prerequisiti e alcune limitazioni del backend previste dal modello corrente. Tra i controlli presenti ci sono i percorsi filesystem assoluti, il requisito `fail_closed` quando sono dichiarati requisiti obbligatori, e `no_new_privs` come prerequisito per Landlock e Seccomp obbligatori.

La validazione non dimostra che un controllo sia stato applicato: verifica soltanto la coerenza dei dati dichiarati secondo le regole attualmente implementate.

## `policy_free.c`

Libera le stringhe e gli array allocati per una struttura `Policy`, quindi azzera la struttura. È usato sia per ripulire una policy valida sia per liberare i dati parziali in caso di errore.

## `Makefile`

Descrive come compilare i sorgenti del policy engine e collegare libyaml per produrre `launcher`. Il target di pulizia rimuove gli oggetti e l'eseguibile generati; non compila né esegue i test che si trovano nelle altre directory.
