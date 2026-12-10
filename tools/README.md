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

#### Test 2 - no_new_privs attivato
```bash
setpriv --no-new-privs ./probe0 | grep no_new_privs
```

**Output:**
```text
no_new_privs=1
```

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

#### Test 4 - tentativo di riduzione privilegi(da utente normale) con la rimozione della capability CAP_NET_RAW
```bash
capsh --drop=cap_net_raw -- -c './probe0'
```

**Output:**
```text
unable to raise CAP_SETPCAP for BSET changes: Operation not permitted
```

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

#### Test 4 - test di controllo: unshare --time
Senza privilegi
```bash
unshare --time --fork ./probe_ns --compare mia_baseline.txt
```

**Output:**
```text
unshare: unshare failed: Operazione non permessa
```

Il comando fallisce con "Operazione non permessa" (EPERM). Creare un time namespace richiede la capability CAP_SYS_ADMIN: la shell utente non ce l'ha, e il kernel rifiuta. Non è un errore di sintassi né di supporto: è un limite di privilegi.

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

