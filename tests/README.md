# File della directory `tests/`

Questa directory raccoglie prove mirate sui singoli meccanismi e sulle condizioni del processo. Sono esperimenti indipendenti: il loro superamento non equivale a verificare una sandbox completa né l'interazione di tutti i meccanismi.

## `landlock_test.c`

Crea un'area temporanea con una directory autorizzata e una ristretta. Un processo figlio applica un ruleset Landlock e prova a creare file, leggere file e leggere il contenuto delle directory. Il processo padre resta senza restrizioni e rimuove i dati temporanei al termine.

La prova copre le operazioni filesystem incluse nel ruleset del test. Non verifica ancora l'esecuzione di programmi o la traduzione della policy YAML in regole Landlock.

## `nice_test.c`

Legge le capability effettive e il limite `RLIMIT_NICE`, poi cambia la priorità del processo di prova e controlla il valore osservato. Usa entrambi i dati per stabilire se un aumento di priorità debba essere consentito.

La prova modifica solo la priorità del proprio processo, che termina al termine del test. Misura il comportamento dell'ambiente corrente; da sola non dimostra che il launcher abbia rimosso una capability.

## `probe_caps_full.c`

Legge da `/proc/self/status` i cinque insiemi di capability: inheritable, permitted, effective, bounding e ambient. Mostra le maschere e i nomi conosciuti, segnalando separatamente i bit che la tabella compilata non sa nominare.

È una sonda di osservazione: non modifica le capability.

## `seccomp_test.c`

Prova a creare una directory prima e dopo aver installato un filtro Seccomp che nega `mkdir`. Dopo l'installazione verifica anche `no_new_privs` e la modalità Seccomp riportate dal kernel. Usa una directory temporanea esclusiva e la rimuove al termine.

Il filtro del test consente le altre syscall e nega una sola chiamata. La prova dimostra l'efficacia di quella regola, non la correttezza di un profilo allowlist per un'applicazione reale.

## `suid_helper.c`

Stampa UID reale ed effettivo osservati durante l'esecuzione. Il codice di uscita comunica al test se i due UID differiscono, così `suid_test.c` può verificare il risultato senza interpretare l'output testuale.

## `suid_test.c`

Avvia `suid_helper` prima e dopo aver impostato `no_new_privs`. Controlla che il primo avvio acquisisca l'UID effettivo tramite SUID e che il secondo non lo acquisisca.

La prova richiede che l'helper sia predisposto con proprietario e bit SUID appropriati e deve essere eseguita da un utente non root. Il test non configura da solo questi prerequisiti.
