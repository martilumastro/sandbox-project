# File della directory `tests/`

Questa directory raccoglie prove mirate sui singoli meccanismi e sulle condizioni del processo. Sono esperimenti indipendenti e il loro superamento non equivale a verificare una sandbox completa né l'interazione di tutti i meccanismi.

## `landlock_test.c`

Crea un'area temporanea con una directory autorizzata e una ristretta. Un processo figlio applica un ruleset Landlock e prova a creare file, leggere file e leggere il contenuto delle directory. Il processo padre resta senza restrizioni e rimuove i dati temporanei al termine.

La prova copre le operazioni filesystem incluse nel ruleset del test. Non verifica ancora l'esecuzione di programmi o la traduzione della policy YAML in regole Landlock.

```bash
gcc -Wall -Wextra -Wpedantic -std=c11 landlock_test.c -o landlock_test
./landlock_test
```

**Output:**
```text
Test directories created under /tmp/landlock-test.rrVSsu
Landlock ABI version: 7
Landlock ruleset created with fd: 3
Landlock ruleset applied successfully
Successfully created file: /tmp/landlock-test.rrVSsu/allowed/write.txt
Access correctly denied: /tmp/landlock-test.rrVSsu/restricted/write.txt
File read correctly allowed: /tmp/landlock-test.rrVSsu/allowed/read.txt
File read correctly denied: /tmp/landlock-test.rrVSsu/restricted/read.txt
Directory read correctly allowed: /tmp/landlock-test.rrVSsu/allowed
Directory read correctly denied: /tmp/landlock-test.rrVSsu/restricted
```

**Significato:** il programma crea due directory temporanee, allowed e restricted, dentro una directory di test in /tmp. Poi crea un ruleset Landlock che permette le operazioni solo sotto allowed, e lo applica al processo (dopo aver impostato no_new_privs). Da quel momento, il processo è confinato: può leggere e scrivere solo in allowed, mentre tutto ciò che sta in restricted viene negato.

L'output conferma che il confinamento funziona su tre fronti:

- scrittura: creare un file in allowed riesce (Successfully created file), in restricted fallisce con EACCES (Access correctly denied);

- lettura di file: leggere un file in allowed riesce (File read correctly allowed), in restricted fallisce (File read correctly denied);

- lettura di directory: listare allowed riesce (Directory read correctly allowed), restricted fallisce (Directory read correctly denied).

## `nice_test.c`

Legge le capability effettive e il limite `RLIMIT_NICE`, poi cambia la priorità del processo di prova e controlla il valore osservato. Usa entrambi i dati per stabilire se un aumento di priorità debba essere consentito.

La prova modifica solo la priorità del proprio processo, che termina al termine del test. Misura il comportamento dell'ambiente corrente; da sola non dimostra che il launcher abbia rimosso una capability.

### Esecuzione e risultato
```bash
gcc -Wall -Wextra -Wpedantic -std=c11 nice_test.c -o nice_test
./nice_test
```

**Output:**
```text
Initial nice value: 0
CapEff=0x0000000000000000, CAP_SYS_NICE=not effective
RLIMIT_NICE soft limit: 0
Testing lower scheduling priority (nice 0 -> 10)
nice value changed and verified: 10
Testing higher scheduling priority (nice 10 -> -10); expected denied
Priority increase denied as expected; nice remains 10
```

**Significato:** il test legge lo stato del processo, poi prova a cambiare la priorità in due direzioni.

Initial nice value: 0: il processo parte con priorità normale.

CapEff=0x0, CAP_SYS_NICE=not effective: il processo non ha la capability che servirebbe per aumentare la priorità.

RLIMIT_NICE soft limit: 0: non c'è margine configurato per alzare la priorità.

Poi prova a ridurre la priorità (da 0 a 10), l'operazione riesce perché renderlo meno prioritario è sempre permesso. Infine prova ad aumentarla (da 10 a -10), il kernel la rifiuta perché mancano capability e limite. Il nice resta 10, quindi il tentativo fallito non ha cambiato nulla.

 In breve, il risultato mostra come un processo senza privilegi può solo peggiorare la propria priorità, non migliorarla.

## `probe_caps_full.c`

Legge da `/proc/self/status` i cinque insiemi di capability: inheritable, permitted, effective, bounding e ambient. Mostra le maschere e i nomi conosciuti, segnalando separatamente i bit che la tabella compilata non sa nominare.
È una sonda di osservazione e non modifica le capability.

### Esecuzione e risultato
```bash
gcc -Wall -Wextra -Wpedantic -std=c11 probe_caps_full.c -o probe_caps_full
./probe_caps_full
```

**Output:**
```text
Mask values read successfully:
Inheritable: 
Mask: 0x0000000800000000
  CAP_WAKE_ALARM
Permitted: 
Mask: 0x0000000000000000
Effective: 
Mask: 0x0000000000000000
Bounding: 
Mask: 0x000001ffffffffff
  CAP_CHOWN
  CAP_DAC_OVERRIDE
  CAP_DAC_READ_SEARCH
  CAP_FOWNER
  CAP_FSETID
  CAP_KILL
  CAP_SETGID
  CAP_SETUID
  CAP_SETPCAP
  CAP_LINUX_IMMUTABLE
  CAP_NET_BIND_SERVICE
  CAP_NET_BROADCAST
  CAP_NET_ADMIN
  CAP_NET_RAW
  CAP_IPC_LOCK
  CAP_IPC_OWNER
  CAP_SYS_MODULE
  CAP_SYS_RAWIO
  CAP_SYS_CHROOT
  CAP_SYS_PTRACE
  CAP_SYS_PACCT
  CAP_SYS_ADMIN
  CAP_SYS_BOOT
  CAP_SYS_NICE
  CAP_SYS_RESOURCE
  CAP_SYS_TIME
  CAP_SYS_TTY_CONFIG
  CAP_MKNOD
  CAP_LEASE
  CAP_AUDIT_WRITE
  CAP_AUDIT_CONTROL
  CAP_SETFCAP
  CAP_MAC_OVERRIDE
  CAP_MAC_ADMIN
  CAP_SYSLOG
  CAP_WAKE_ALARM
  CAP_BLOCK_SUSPEND
  CAP_AUDIT_READ
  CAP_PERFMON
  CAP_BPF
  CAP_CHECKPOINT_RESTORE
Ambient: 
Mask: 0x0000000000000000
```

**Significato:** il programma legge i cinque insiemi di capability del processo e li mostra in formato leggibile. I valori corrispondono allo stato di un processo utente normale:

- Inheritable = 0x800000000 (CAP_WAKE_ALARM): il processo può ereditare solo questa capability, un dettaglio di systemd/Fedora, non un privilegio pericoloso.
- Permitted = 0x0: nessuna capability permessa, il processo non può usarne nessuna.
- Effective = 0x0: nessuna capability attiva in questo momento (coerente con probe0).
- Bounding = 0x1ffffffffff: il "tetto massimo" è pieno, cioè tutte le 41 capability sono teoricamente raggiungibili ma il processo non ne ha il permesso (Permitted=0). Come nel test 1 di probe0, questo è un potenziale che un sandbox deve chiudere.
- Ambient = 0x0: nessuna capability ambient.

#### Verifica incrociata del parsing
Output del grep diretto:
```bash
grep -E '^(CapInh|CapPrm|CapEff|CapBnd|CapAmb):' /proc/self/status
```

**Output:**
```text
CapInh:	0000000800000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000

```

Output del programma (estratto):
```text
Inheritable: Mask: 0x0000000800000000  (CAP_WAKE_ALARM)
Permitted:   Mask: 0x0000000000000000
Effective:   Mask: 0x0000000000000000
Bounding:    Mask: 0x000001ffffffffff   (tutte le 41 capability)
Ambient:     Mask: 0x0000000000000000
```

**Significato:** il grep diretto su /proc/self/status mostra i valori grezzi (a meno del prefisso 0x e della decodifica in nomi). Confrontandoli con l'output del programma, si vede che coincidono riga per riga. Questo conferma che il parsing è corretto, il programma non tronca, né perde bit, né interpreta male i valori. La decodifica in nomi (CAP_WAKE_ALARM, le 41 capability del bounding) è coerente con le maschere lette.

## `seccomp_test.c`

Prova a creare una directory prima e dopo aver installato un filtro Seccomp che nega `mkdir`. Dopo l'installazione verifica anche `no_new_privs` e la modalità Seccomp riportate dal kernel. Usa una directory temporanea esclusiva e la rimuove al termine.

Il filtro del test consente le altre syscall e nega una sola chiamata. La prova dimostra l'efficacia di quella regola, non la correttezza di un profilo allowlist per un'applicazione reale.

### Esecuzione e risultato
```bash
gcc -Wall -Wextra -Wpedantic -std=c11 seccomp_test.c -o seccomp_test \ $(pkg-config --cflags --libs libseccomp)
./seccomp_test
```

**Output:**
```text
Testing mkdir() before installing seccomp filter...
Directory created successfully: /tmp/seccomp-test.8Ut9iV/before
Installing seccomp filter...
Seccomp rule added successfully
PR_SET_NO_NEW_PRIVS set successfully
Seccomp filter loaded successfully
Kernel state verified: NoNewPrivs=1, Seccomp=filter
Testing mkdir() after installing seccomp filter...
mkdir() failed: Operation not permitted
Seccomp filter is working correctly: mkdir() was blocked as expected.
```

**Significato:** il programma verifica che un filtro seccomp blocchi davvero una syscall, non solo che sia "installato".

- Directory created successfully: .../before: prima del filtro, mkdir funziona normalmente.
- Seccomp rule added successfully, PR_SET_NO_NEW_PRIVS set successfully, Seccomp filter loaded successfully: il filtro è stato costruito, il prerequisito no_new_privs è stato impostato (senza, seccomp_load fallirebbe con EACCES), e il filtro è stato caricato nel kernel.
- Kernel state verified: NoNewPrivs=1, Seccomp=filter: il programma chiede al kernel di confermare lo stato (PR_GET_NO_NEW_PRIVS e PR_GET_SECCOMP), invece di fidarsi solo del valore di ritorno di seccomp_load. Questo è un controllo in più: il filtro è davvero attivo, non solo "caricato senza errori".
- mkdir() failed: Operation not permitted: dopo il filtro, mkdir fallisce con EPERM. È la prova che il filtro blocca la syscall, non solo che esiste.
- Seccomp filter is working correctly: mkdir() was blocked as expected.: il test è conclusivo.

In breve se seccomp_mode=2 (probe0) mostrava solo la presenza di un filtro; questo test dimostra che svolge anche correttamente il lavoro, bloccando la syscall scelta. La differenza tra "configurato" e "funzionante" è esattamente ciò che il test misura.

## `suid_helper.c`

Stampa UID reale ed effettivo osservati durante l'esecuzione. Il codice di uscita comunica al test se i due UID differiscono, così `suid_test.c` può verificare il risultato senza interpretare l'output testuale.

### Esecuzione e risultato

Esito senza SUID
```bash
gcc -Wall -Wextra -Wpedantic -std=c11 seccomp_test.c -o seccomp_test \ $(pkg-config --cflags --libs libseccomp)
./seccomp_test
```

**Output:**
```text
Real UID: 1000
Effective UID: 1000
```

**Significato:** il programma è un normale eseguibile dell'utente, UID reale ed effettivo coincidono. È lo stato di partenza, prima di qualsiasi privilegio speciale.

Esito con bit SUID attivo
```bash
sudo chown root:root suid_helper
sudo chmod 4755 suid_helper
./suid_helper
```

**Output:**
```text
Real UID: 1000
Effective UID: 0
```

**Significato:** dopo chown root:root e chmod 4755, il binario appartiene a root ed è eseguibile con il bit SUID. L'output mostra come: l'UID effettivo diventa 0 (root), mentre quello reale resta 1000. È la prova che il meccanismo SUID funziona (senza no_new_privs, un binario SUID-root eleva i privilegi).

## `suid_test.c`

Avvia `suid_helper` prima e dopo aver impostato `no_new_privs`. Controlla che il primo avvio acquisisca l'UID effettivo tramite SUID e che il secondo non lo acquisisca.

La prova richiede che l'helper sia predisposto con proprietario e bit SUID appropriati e deve essere eseguita da un utente non root. Il test non configura da solo questi prerequisiti.

### Esecuzione e risultato
#### Verifica che no_new_privs blocca l'escalation dopo Esito con bit SUID attivo con suid_helper 

```bash
gcc -Wall -Wextra -Wpedantic -std=c11 suid_test.c -o suid_test
./suid_test
```

**Output:**
```text
Execution without NoNewPrivs
[Parent before NNP] Real UID: 1000
[Parent before NNP] Effective UID: 1000
[Parent] Executing helper (the following lines are from the child):
Real UID: 1000
Effective UID: 0
The child process reported the expected effective UID state
Result of first execution: the helper acquired an effective UID through SUID.

Execution with NoNewPrivs
Successfully enabled NoNewPrivs
[Parent after NNP] Real UID: 1000
[Parent after NNP] Effective UID: 1000
[Parent] Executing helper (the following lines are from the child):
Real UID: 1000
Effective UID: 1000
The child process reported the expected effective UID state
Result of second execution: NoNewPrivs prevented SUID elevation.
```

**Significato:** il test esegue lo stesso binario SUID-root due volte, in due condizioni diverse.

- Prima esecuzione (senza no_new_privs): il genitore ha UID reali ed effettivi 1000. Esegue suid_helper (il binario SUID-root), e il figlio riporta Effective UID: 0, il bit SUID ha concesso i privilegi di root. L'escalation è avvenuta, ed è il comportamento atteso in assenza di protezioni.
- Seconda esecuzione (con no_new_privs): il genitore attiva no_new_privs e riesegue suid_helper. Il figlio riporta Effective UID: 1000, il bit SUID è stato ignorato, l'UID effettivo non è cambiato. L'escalation è bloccata, ed è il comportamento atteso quando no_new_privs è attivo.

In breve, non basta che no_new_privs sia "impostato" (probe0), deve impedire l'escalation (questo test); questo output mostra come nel primo caso il meccanismo SUID funziona, mentre nel secondo no_new_privs lo blocca.
