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


### Esecuzione e risultato
#### Compilazione Makefile e creazione file oggetto
```bash
make clean

make
```

**Output:**
```text
rm -f main.o policy_parser.o policy_validator.o policy_free.o launcher
gcc -Wall -Wextra -Wpedantic -std=c11 -c main.c -o main.o
gcc -Wall -Wextra -Wpedantic -std=c11 -c policy_parser.c -o policy_parser.o
gcc -Wall -Wextra -Wpedantic -std=c11 -c policy_validator.c -o policy_validator.o
gcc -Wall -Wextra -Wpedantic -std=c11 -c policy_free.c -o policy_free.o
gcc -Wall -Wextra -Wpedantic -std=c11 -o launcher main.o policy_parser.o policy_validator.o policy_free.o -lyaml
```

#### Compilazione e creazione dell'eseguibile "launcher" dal parser, validatore e main
```bash
gcc -Wall -Wextra -Wpedantic -std=c11 main.c policy_parser.c policy_validator.c policy_free.c -o launcher -lyaml
```

#### Esecuzione: legge la policy YAML, la valida e stampa il risultato

```bash
./launcher ../policies/base.yaml
```

**Output:**
```text
r=== Policy ===
version: 0.1
description: Minimal policy for a sandboxed application
category: base

=== Namespaces ===
mnt=1 pid=1 net=1 ipc=1 uts=1 user=1 cgroup=1 time=0

=== Filesystem ===
handled_operations: 5
  op[0]=0
  op[1]=1
  op[2]=2
  op[3]=3
  op[4]=4
write: 1
  write[0]=/tmp
read: 4
  read[0]=/usr
  read[1]=/lib
  read[2]=/lib64
  read[3]=/etc
deny: 2
  deny[0]=/etc/shadow
  deny[1]=/root

=== Syscalls ===
profile: 0
allow: 0
deny: 2
  deny[0]=ptrace
  deny[1]=execve

=== Capabilities ===
drop: 0

=== MAC ===
selinux_domain: myapp_t
status: 0

=== Requirements ===
fail_closed: 1
mandatory: 4
  mandatory[0]=0
  mandatory[1]=1
  mandatory[2]=2
  mandatory[3]=3
order: 3
  order[0]=0
  order[1]=1
  order[2]=2

=== BPF LSM ===
status: 0
rule: 0

=== Validation ===
Policy is valid
```
