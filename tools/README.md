# File della directory `tools/`

Questa directory contiene sonde per osservare proprietà del kernel e del processo. Le sonde riportano dati sull'ambiente in cui vengono eseguite: i risultati raccolti in WSL non sostituiscono le verifiche sull'ambiente Fedora di riferimento.

## `landlock_abi.c`

Interroga il kernel per ottenere la versione ABI Landlock disponibile. Distingue l'assenza del supporto, la disabilitazione a runtime e gli errori inattesi.

La sonda non crea regole e non dimostra che un ruleset blocchi o consenta operazioni specifiche; questo comportamento è verificato da `tests/landlock_test.c`.

### Esecuzione e risultato
```bash
gcc -Wall -o landlock_abi landlock_abi.c
./landlock_abi
```

**Output:**
```text
landlock_abi=7
```

**Significato:** il kernel supporta Landlock e la versione ABI più alta disponibile è la 7. Se il kernel non supportasse Landlock, il programma restituirebbe un codice negativo (-1 per ENOSYS, -2 per EOPNOTSUPP, -3 per altri errori).

## `probe0.c`

Raccoglie lo stato del processo da procfs e sysfs: `no_new_privs`, modalità Seccomp, tutti e cinque gli insiemi di capability, label di sicurezza e modalità SELinux quando disponibile. Valida le maschere esadecimali e segnala i bit capability non riconosciuti.

L'assenza dell'interfaccia SELinux viene riportata come dato non disponibile e non invalida le altre misure del processo.

### Esecuzione e risultato

```bash
gcc -Wall -Wextra -Wpedantic -std=c11 probe0.c -o probe0
```

#### Test 1 - baseline
```bash
./probe0
```

**Output:**
```text
no_new_privs=0
seccomp_mode=0
capinh=0x800000000 (CAP_WAKE_ALARM)
capprm=0x0 (none)
capeff=0x0 (none)
capbnd=0x1ffffffffff (CAP_CHOWN,CAP_DAC_OVERRIDE,CAP_DAC_READ_SEARCH,CAP_FOWNER,CAP_FSETID,CAP_KILL,CAP_SETGID,CAP_SETUID,CAP_SETPCAP,CAP_LINUX_IMMUTABLE,CAP_NET_BIND_SERVICE,CAP_NET_BROADCAST,CAP_NET_ADMIN,CAP_NET_RAW,CAP_IPC_LOCK,CAP_IPC_OWNER,CAP_SYS_MODULE,CAP_SYS_RAWIO,CAP_SYS_CHROOT,CAP_SYS_PTRACE,CAP_SYS_PACCT,CAP_SYS_ADMIN,CAP_SYS_BOOT,CAP_SYS_NICE,CAP_SYS_RESOURCE,CAP_SYS_TIME,CAP_SYS_TTY_CONFIG,CAP_MKNOD,CAP_LEASE,CAP_AUDIT_WRITE,CAP_AUDIT_CONTROL,CAP_SETFCAP,CAP_MAC_OVERRIDE,CAP_MAC_ADMIN,CAP_SYSLOG,CAP_WAKE_ALARM,CAP_BLOCK_SUSPEND,CAP_AUDIT_READ,CAP_PERFMON,CAP_BPF,CAP_CHECKPOINT_RESTORE)
capamb=0x0 (none)
selinux_label=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023
selinux_mode=enforcing
```

**Significato:** è lo stato di un processo normale appena avviato dalla shell. Non ha nessuna protezione attiva: no_new_privs=0 (nessun blocco sull'acquisizione di privilegi), seccomp_mode=0 (nessun filtro sulle syscall), capprm=0 e capeff=0 (nessun privilegio speciale attivo in questo momento). Il capbnd è pieno, non è un privilegio che il processo sta usando, ma indica il massimo che potrebbe raggiungere se eseguisse un programma con privilegi speciali (file capability o SUID). Per un sandbox, questo tetto va chiuso, altrimenti il processo può riconquistare privilegi. capinh contiene CAP_WAKE_ALARM, un dettaglio di systemd. SELinux è attivo (enforcing), ma il processo è in unconfined_t, cioè non è confinato.

#### Test 2 - no_new_privs attivato
```bash
setpriv --no-new-privs ./probe0 | grep no_new_privs
```

**Output:**
```text
no_new_privs=1
```

**Significato:** il comando setpriv ha attivato il blocco no_new_privs prima di avviare la sonda, la sonda individua la variazione di valore (da 0 a 1). Questo dimostra che la sonda è in grado di accorgersi quando una protezione viene attivata.

#### Test 3 - esecuzione dentro bubblewrap
```bash
wrap --unshare-all --die-with-parent --ro-bind / / ./probe0
```

**Output:**
```text
no_new_privs=1
seccomp_mode=0
capinh=0x0 (none)
capprm=0x0 (none)
capeff=0x0 (none)
capbnd=0x0 (none)
capamb=0x0 (none)
selinux_label=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023
selinux_mode=enforcing
```

**Significato:** dentro bwrap, il processo ha no_new_privs=1 e tutte le capability azzerate, incluso il "tetto massimo" (capbnd=0). Questo significa che il processo non ha privilegi attivi e non può più riconquistarli: anche se eseguisse un programma con privilegi speciali, il tetto a zero glielo impedirebbe. Però bwrap non attiva seccomp (seccomp_mode=0) e non cambia il dominio SELinux (resta unconfined_t). Quindi bwrap copre namespace e capability, ma seccomp e SELinux restano scoperti e vanno gestiti separatamente dal launcher.

#### Test 4 - tentativo di riduzione privilegi(da utente normale) con la rimozione della capability CAP_NET_RAW
```bash
capsh --drop=cap_net_raw -- -c './probe0'
```

**Output:**
```text
unable to raise CAP_SETPCAP for BSET changes: Operation not permitted
```

**Significato:** il comando capsh prova a togliere una capability dal "tetto massimo", ma non ci riesce, questo perché per modificare il tetto serve un privilegio speciale (CAP_SETPCAP) che un utente normale non ha, risultato: il kernel rifiuta l'operazione con Operation not permitted. 

Non è un errore del comando, è una protezione del sistema. Per il launcher, questo significa che, se parte come utente normale, non può abbassare il tetto da solo, deve verificare che qualcun altro (bwrap, systemd) lo abbia già fatto oppure partire con privilegi elevati per farlo e poi abbassarli.

## `probe_ns.c`

In modalità di acquisizione salva la disponibilità e gli identificatori dispositivo/inode dei namespace del processo. In modalità di confronto confronta tali identificatori con una baseline e distingue namespace uguali, diversi, indisponibili o non confrontabili.

Un ID diverso dimostra che il processo si trova in un'istanza di namespace diversa; da solo non prova quali risorse siano effettivamente isolate né che i controlli applicativi funzionino. Dopo cambiamenti al formato della baseline, occorre acquisirne una nuova.

### Esecuzione e risultato

```bash
gcc -Wall -Wextra -Wpedantic -std=c11 probe_ns.c -o probe_ns
```

#### Test 1 - baseline sull'host
```bash
./probe_ns --capture mia_baseline.txt
```

**Output:**
```text
Namespace Information:
mnt: Available (dev: 4, ino: 4026531832)
pid: Available (dev: 4, ino: 4026531836)
net: Available (dev: 4, ino: 4026531833)
ipc: Available (dev: 4, ino: 4026531839)
uts: Available (dev: 4, ino: 4026531838)
user: Available (dev: 4, ino: 4026531837)
cgroup: Available (dev: 4, ino: 4026531835)
time: Available (dev: 4, ino: 4026531834)
Baseline saved to mia_baseline.txt
```

**Significato:** il programma misura gli otto namespace del processo corrente e li salva in mia_baseline.txt; ogni namespace ha un'etichetta "Available" con due numeri (dev e ino), che insieme identificano in modo univoco quel namespace. Questi valori diventano il riferimento (o baseline) rispetto cui confrontare i test successivi. La baseline va presa fuori dal sandbox (se la si prendessesse dentro, si confronterebbe il sandbox con se stesso).

#### Test 2 - controllo sanità sull'host
```bash
./probe_ns --compare mia_baseline.txt
```

**Output:**
```text
Namespace comparison:
mnt: Shared
pid: Shared
net: Shared
ipc: Shared
uts: Shared
user: Shared
cgroup: Shared
time: Shared
```

**Significato:** il programma rilegge gli stessi namespace e li confronta con la baseline. Tutti risultano "Shared", cioè identici al riferimento, è la verifica che la sonda non produce falsi positivi, se qui comparisse un output come "Different namespace ID" ci sarebbe un bug nel confronto dato che siamo nello stesso contesto di quando abbiamo preso la baseline. Dopo questo controllo si può passare al test con bwrap.

#### Test 3 - esecuzione dentro bubblewrap
```bash
bwrap \
  --unshare-all \
  --ro-bind / / \
  --proc /proc \
  --dev /dev \
  --chdir "$PWD" \
  "$PWD/probe_ns" --compare "$PWD/mia_baseline.txt"
```

**Output:**
```text
Namespace comparison:
mnt: Different namespace ID
pid: Different namespace ID
net: Different namespace ID
ipc: Different namespace ID
uts: Different namespace ID
user: Different namespace ID
cgroup: Different namespace ID
time: Shared
```

**Significato:** bwrap --unshare-all crea namespace separati per sette categorie su otto: mount, PID, rete, IPC, UTS, utente, cgroup. Per tutte queste il programma rileva "Different namespace ID", cioè il processo è in un namespace nuovo, diverso da quello dell'host. Il time namespace, invece, resta "Shared", bwrap non lo isola, perché la versione 0.11.0 non espone un'opzione per farlo. Questo non è un errore della sonda né un limite del kernel; è un limite dello strumento che il test successivo conferma.

#### Test 4 - test di controllo: unshare --time
Senza privilegi
```bash
unshare --time --fork ./probe_ns --compare mia_baseline.txt
```

**Output:**
```text
unshare: unshare failed: Operazione non permessa
```

Il comando fallisce con "Operazione non permessa" (EPERM). Creare un time namespace richiede la capability CAP_SYS_ADMIN: la shell utente non ce l'ha, e il kernel rifiuta. Non è un errore di sintassi né di supporto, è un limite di privilegi.

Con sudo
```bash
sudo unshare --time --fork ./probe_ns --compare mia_baseline.txt
```

**Output:**
```text
Namespace comparison:
mnt: Shared
pid: Shared
net: Shared
ipc: Shared
uts: Shared
user: Shared
cgroup: Shared
time: Different namespace ID
```

**Significato:**

**Senza privilegi:** il comando unshare prova a creare un time namespace, ma fallisce con "Operazione non permessa" (EPERM). Creare un time namespace richiede la capability CAP_SYS_ADMIN, che un utente normale non ha. Non è un errore di sintassi né un limite del kernel; è una protezione del sistema che impedisce a un utente normale di isolare il tempo.

**Con sudo:** eseguito come root, unshare --time riesce a creare il time namespace e la sonda lo rileva (time: Different namespace ID). Tutti gli altri namespace restano "Shared" perché unshare --time isola solo il tempo. Questo test dimostra come il kernel sa isolare il time namespace, la sonda lo rileva correttamente e il limite del test 3 è esclusivamente di bwrap 0.11.0 che non espone l'opzione.
