# File della directory `tests/`

Questa directory raccoglie prove mirate sui singoli meccanismi e sulle condizioni del processo. Sono esperimenti indipendenti: il loro superamento non equivale a verificare una sandbox completa né l'interazione di tutti i meccanismi.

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

## `probe_caps_full.c`

Legge da `/proc/self/status` i cinque insiemi di capability: inheritable, permitted, effective, bounding e ambient. Mostra le maschere e i nomi conosciuti, segnalando separatamente i bit che la tabella compilata non sa nominare.

È una sonda di osservazione: non modifica le capability.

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
