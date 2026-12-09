#### [!WARNING] Progetto in fase di sviluppo

Questo progetto è attualmente in fase di studio, progettazione e sviluppo.
Alcune funzionalità potrebbero essere incomplete, sperimentali, non documentate o soggette a modifiche.
Il repository è pubblicamente accessibile per finalità di documentazione e sviluppo. Il progetto non deve essere considerato stabile né pronto per un utilizzo in ambiente di produzione.

# Sistema di sandboxing applicativo per Linux

## 1. Introduzione

Il progetto propone la realizzazione di un sistema di **sandboxing applicativo per Linux**, basato su una policy dichiarativa che unifica diversi meccanismi di sicurezza già disponibili nel kernel e nello userspace. L'efficacia del sistema sarà valutata attraverso test mirati e strumenti di verifica.

I test dovranno coprire aspetti differenti:

- individuare quale meccanismo blocca una determinata operazione;
- verificare cosa accade quando un meccanismo fallisce;
- valutare se e in che misura la policy riduce gli errori di configurazione;
- verificare che le protezioni siano effettivamente attive, e non soltanto configurate.

È inoltre prevista la realizzazione, in C, di un componente basato su **BPF LSM**, con l'obiettivo di introdurre un controllo mirato a livello kernel. La specifica lacuna di sicurezza da affrontare sarà scelta sulla base dei risultati sperimentali. La protezione dei file eseguibili costituisce un'ipotesi iniziale, non un risultato già acquisito né l'unico possibile obiettivo.

### 1.1 Principi di sicurezza

Durante lo sviluppo occorre tenere presenti i seguenti principi:

- **Least privilege** (minimo privilegio);
- **Fail-safe defaults** (impostazioni predefinite sicure);
- **Complete mediation** (controllo di ogni accesso);
- **Defense in depth** (difesa in profondità).

### 1.2 Proprietà e obiettivi di sicurezza

Il progetto considera principalmente due proprietà:

- **Segretezza:** impedire che un'applicazione legga dati o risorse non autorizzati.
- **Integrità:** impedire che un'applicazione modifichi file, configurazioni o risorse al di fuori dei permessi concessi.

A queste si aggiungono:

- riduzione della superficie d'attacco del kernel;
- contenimento delle comunicazioni di rete, quando previsto dalla policy;
- robustezza del processo di applicazione delle restrizioni.

Il sistema non sarà considerato sicuro soltanto perché riesce ad avviare un'applicazione o perché i comandi di configurazione terminano senza errori. La verifica dovrà dimostrare che i controlli previsti sono effettivamente attivi e che gli scenari non autorizzati vengono gestiti secondo le aspettative.

## 2. Modello di minaccia

Il modello principale considera un'applicazione non fidata o compromessa, eseguita con i normali privilegi dell'utente, che tenta di oltrepassare i confini della sandbox per:

- accedere a file e risorse non autorizzati;
- modificare risorse;
- invocare syscall non necessarie;
- creare processi;
- comunicare in rete oltre quanto consentito.

L'obiettivo è contenere queste attività e ridurre l'impatto di un'eventuale compromissione dell'applicazione.

## 3. Meccanismi di isolamento

I meccanismi del backend di isolamento devono essere applicati seguendo un ordine vincolato dalle rispettive dipendenze.

| Ordine | Meccanismo | Backend / strumento | Prerequisito |
|---:|---|---|---|
| 1 | `no_new_privs` | `prctl(PR_SET_NO_NEW_PRIVS)` | Nessuno |
| 2 | Namespaces | `bubblewrap` (`--unshare-all`, `--ro-bind`, ecc.) | User namespace abilitati |
| 3 | Capabilities | Azzeramento di `CapEff`, `CapPrm`, `CapBnd`, `CapAmb` (oppure delega a `bubblewrap`) | Nessuno |
| 4 | Landlock | `landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self` | `no_new_privs` |
| 5 | SELinux | Transizione di dominio tramite policy di sistema (`typebounds` o `nnp_transition`) | Policy caricata e binario etichettato |
| 6 | Seccomp | `libseccomp` (`seccomp_init`, `seccomp_rule_add`, `seccomp_load`) | `no_new_privs` |
| 7 | BPF LSM | Programma C collegato a un hook LSM (da sviluppare) | `CAP_BPF` o privilegi equivalenti; hook disponibile |

### 3.1 Significato dei meccanismi e motivazione dell'ordine

#### 1. `no_new_privs`

- **Cosa fa:** impedisce al processo di acquisire nuovi privilegi tramite operazioni successive.
- **Strumento:** `prctl(PR_SET_NO_NEW_PRIVS, 1)`.
- **Prerequisito:** nessuno.
- **Perché è il primo:** per un processo non privilegiato, Landlock e Seccomp richiedono che `no_new_privs` sia già attivo, salvo configurazioni con privilegi equivalenti.

#### 2. Namespaces

- **Cosa fanno:** isolano la vista del processo rispetto a determinate risorse del sistema, come processi, mount e rete.
- **Strumento:** `bubblewrap` (`bwrap`), con opzioni quali `--unshare-all` e `--ro-bind`.
- **Prerequisito:** gli user namespace devono essere abilitati dal kernel.
- **Perché sono applicati in questa fase:** l'isolamento della vista del sistema è un'operazione strutturale dell'ambiente. È opportuno predisporre l'ambiente isolato prima di applicare le restrizioni più specifiche sulle operazioni consentite.
- **Verifica da completare:** documentare il comando utilizzato per verificare il supporto agli user namespace e il relativo esito.

#### 3. Capabilities

- **Cosa fanno:** le capabilities suddividono i privilegi tradizionalmente associati a root in permessi granulari.
- **Azione prevista:** azzerare, per quanto richiesto dal modello, `CapEff`, `CapPrm`, `CapBnd` e `CapAmb`.
- **Strumenti:** operazioni tramite `prctl` e/o gestione dei relativi insiemi; in alternativa, valutare la delega a `bubblewrap`.
- **Prerequisito:** nessuno specifico.
- **Perché sono applicate prima di Landlock e Seccomp:** il processo non deve mantenere privilegi che potrebbero consentirgli di aggirare o interferire con le restrizioni successive.

> **Nota di verifica:** l'azzeramento dei diversi insiemi di capabilities va verificato separatamente. Un `CapEff=0` non dimostra, da solo, che anche `CapPrm`, `CapBnd` e `CapAmb` siano azzerati.

#### 4. Landlock

- **Cosa fa:** permette a un processo di auto-restringere l'accesso a file e directory e alle relative operazioni. Le restrizioni possono essere ereditate dai processi figli.
- **Syscall utilizzate:**
  - `landlock_create_ruleset`: crea il ruleset;
  - `landlock_add_rule`: aggiunge una regola;
  - `landlock_restrict_self`: applica le restrizioni al processo.
- **Prerequisito:** `no_new_privs` deve essere attivo, se il processo non dispone dei privilegi richiesti.
- **Perché viene prima di Seccomp:** il filtro Seccomp potrebbe bloccare le syscall necessarie a creare e applicare le regole Landlock. Per questo motivo Landlock deve essere configurato prima del caricamento del filtro Seccomp.

#### 5. SELinux

- **Cosa fa:** consente di trasferire il processo in un dominio SELinux più restrittivo, ad esempio da `unconfined_t` a `myapp_t`. La policy MAC di sistema determina quindi le operazioni consentite.
- **Strumento:** la transizione avviene durante `execve`, utilizzando una policy di sistema già caricata (ad esempio con `typebounds` o `nnp_transition`, secondo la configurazione adottata).
- **Prerequisiti:**
  - policy SELinux configurata e caricata;
  - binario correttamente etichettato, ad esempio con il tipo previsto dalla policy (`myapp_exec_t`);
  - transizione di dominio configurata e verificata.
- **Verifica:** il launcher dovrà controllare il contesto SELinux del processo, ad esempio leggendo `/proc/self/attr/current`.
- **Posizione nella sequenza:** la transizione deve avvenire prima dell'applicazione del filtro Seccomp, che potrebbe bloccare `execve` o altre syscall necessarie. L'interazione tra la transizione SELinux e le capabilities dovrà essere verificata sperimentalmente: non si deve presumere che la transizione mantenga automaticamente tutte le impostazioni precedenti.

#### 6. Seccomp

- **Cosa fa:** limita le syscall che il processo può invocare tramite filtri che consentono o bloccano determinate chiamate.
- **Strumento:** `libseccomp` (`seccomp_init`, `seccomp_rule_add`, `seccomp_load`).
- **Prerequisito:** `no_new_privs`, se il processo non dispone dei privilegi necessari.
- **Perché viene applicato in questa fase:** il filtro è sostanzialmente irrevocabile e potrebbe bloccare syscall necessarie alla configurazione degli altri meccanismi. Deve quindi essere caricato dopo il completamento del setup.

#### 7. BPF LSM

- **Cosa fa:** introduce un controllo personalizzato a livello kernel, tramite un programma BPF scritto in C e collegato a un hook LSM.
- **Strumenti:** caricamento tramite `bpftool` o `libbpf` e collegamento a un hook disponibile, ad esempio `bprm_check_security` o `file_open`.
- **Prerequisiti:** `CAP_BPF` o privilegi equivalenti e disponibilità dell'hook LSM richiesto.
- **Perché è considerato separatamente:** è un'estensione sperimentale del sistema, non uno dei meccanismi del core inizialmente implementati.
- **Verifiche da completare:** individuare il comando per controllare la disponibilità degli hook e documentarne l'esito.

La posizione operativa definitiva di BPF LSM dovrà essere stabilita in base al punto in cui il controllo deve intervenire e ai privilegi necessari per caricare il programma. Il caricamento del programma e la sua applicazione al processo sandboxato sono due operazioni distinte: il progetto dovrà definire esplicitamente dove e da chi viene eseguito il caricamento.

## 4. Strumenti di supporto e parametri del sistema

Oltre ai meccanismi principali, sono stati esaminati alcuni strumenti e parametri del kernel che incidono sul modello di minaccia o sui prerequisiti dell'ambiente.

| Strumento / parametro | Funzione | Verifica effettuata | Rilevanza per il progetto |
|---|---|---|---|
| `ptrace` / Yama | Limita il controllo tra processi | `cat /proc/sys/kernel/yama/ptrace_scope` | Con `ptrace` poco limitato può essere possibile osservare o manipolare altri processi |
| Lockdown | Impedisce operazioni potenzialmente pericolose anche a root | `cat /sys/kernel/security/lockdown` | Descrive lo stato di protezione dell'integrità/riservatezza del kernel |
| `kernel.unprivileged_bpf_disabled` | Controlla il caricamento di BPF da parte di utenti non privilegiati | `sysctl kernel.unprivileged_bpf_disabled` | Influenza il caricamento del componente BPF LSM |
| `user.max_user_namespaces` | Limita il numero di user namespace | `sysctl user.max_user_namespaces` | È un prerequisito per l'utilizzo di `bubblewrap` senza privilegi |

### 4.1 `ptrace` e Yama

- **Cos'è `ptrace`:** è una syscall che permette a un processo di controllarne un altro, ad esempio leggendo o modificandone la memoria, fermandolo o intervenendo sui registri. È utilizzata da strumenti di debugging come `gdb` e `strace`, ma può anche essere abusata da un processo compromesso per osservare altri processi.
- **Cos'è Yama:** è un modulo LSM che introduce restrizioni aggiuntive sull'utilizzo di `ptrace` tra processi.
- **Parametro:** `kernel.yama.ptrace_scope`.

Valori comunemente previsti:

| Valore | Significato |
|---:|---|
| `0` | Nessuna restrizione aggiuntiva significativa |
| `1` | Restrizioni basate principalmente sulla relazione tra processi; in genere è consentito il controllo dei propri discendenti |
| `2` | Il controllo richiede privilegi amministrativi |
| `3` | `ptrace` è disabilitato |

**Stato rilevato:** durante la preparazione dell'ambiente, il comando `cat /proc/sys/kernel/yama/ptrace_scope` ha restituito `0`.

Questo valore indica che non sono attive le restrizioni aggiuntive di Yama. È quindi un controllo da considerare nel modello di minaccia e da valutare durante la configurazione dell'ambiente: un `ptrace` troppo permissivo può consentire a un'applicazione compromessa di osservare altri processi.

### 4.2 Lockdown

- **Cos'è:** è un meccanismo del kernel che limita anche a root alcune operazioni potenzialmente pericolose per l'integrità del kernel, ad esempio il caricamento di moduli non firmati o l'accesso a determinate interfacce di memoria.
- **Modalità:**
  - `none`: nessuna restrizione Lockdown attiva;
  - `integrity`: protegge l'integrità del kernel;
  - `confidentiality`: applica anche restrizioni orientate alla riservatezza.

**Stato rilevato:** il comando `cat /sys/kernel/security/lockdown` ha indicato la modalità `[none]`.

Il dato è stato documentato come informazione sullo stato del sistema. Resta da valutare se e in quale misura la modalità Lockdown debba essere modificata per gli esperimenti: non va considerata automaticamente un requisito del sandbox applicativo.

### 4.3 `kernel.unprivileged_bpf_disabled = 2`

Questo parametro controlla il caricamento di programmi BPF da parte di utenti non privilegiati.

| Valore | Significato |
|---:|---|
| `0` | Il caricamento da parte di utenti non privilegiati è consentito, nei limiti delle altre verifiche |
| `1` | Il caricamento non privilegiato è disabilitato in modo restrittivo |
| `2` | Il caricamento non privilegiato è disabilitato, ma l'amministratore può modificare l'impostazione |

**Stato rilevato:** `sysctl kernel.unprivileged_bpf_disabled` ha restituito `2`.

Questo significa che il caricamento dei programmi BPF richiede privilegi. Per il componente BPF LSM, il launcher o un componente amministrativo dovrà quindi caricare il programma con i privilegi necessari, ad esempio tramite `CAP_BPF` o un contesto amministrativo adeguato.

### 4.4 `user.max_user_namespaces = 15399`

Questo parametro indica il limite massimo di user namespace che possono essere creati.

Gli user namespace consentono a `bubblewrap` di creare un ambiente isolato anche senza privilegi amministrativi, se il kernel e la configurazione della distribuzione lo permettono.

**Stato rilevato:** `sysctl user.max_user_namespaces` ha restituito `15399`.

Il valore indica che la creazione di user namespace è abilitata ed è quindi una condizione favorevole all'utilizzo di `bubblewrap` senza `sudo`.

## 5. La policy YAML

La policy YAML **non è un livello della pila di isolamento**. È l'input dichiarativo che il launcher legge e traduce in configurazione operativa: rappresenta il contratto tra chi definisce la policy e il sistema che la applica.

La policy descrive quali meccanismi utilizzare e con quali parametri. Deve quindi essere rappresentata **sopra la pila**, con una freccia diretta verso il parser/validatore e il launcher, non come se fosse un meccanismo di sicurezza intermedio.

Esempi di informazioni dichiarabili nella policy:

- namespace da creare o isolare;
- regole di accesso al filesystem;
- syscall consentite o bloccate;
- capabilities da rimuovere;
- contesto SELinux richiesto.

## 6. Schema dell'architettura

Lo schema seguente rappresenta il flusso principale: la policy YAML viene letta e validata dal policy engine; il launcher orchestra l'applicazione dei meccanismi nell'ordine previsto; dopo ogni passaggio vengono eseguite sonde di verifica. L'applicazione viene avviata soltanto se i controlli obbligatori risultano attivi.

```text
┌─────────────────────────────────────────────────────────────┐
│                     POLICY YAML (input)                     │
│ namespaces, filesystem, syscalls, capabilities, mac_context │
└─────────────────────────┬───────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────┐
│              PARSER + VALIDATORE (policy engine)            │
│  legge YAML → struct Policy → valida contraddizioni         │
└─────────────────────────┬───────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────┐
│                      LAUNCHER (orchestratore)               │
│                                                             │
│  1. no_new_privs    ── prctl(PR_SET_NO_NEW_PRIVS)           │
│  2. Namespaces      ── bubblewrap (--unshare-all, --ro-bind)│
│  3. Capability      ── azzeramento CapEff/Prm/Bnd/Amb       │
│  4. Landlock        ── ruleset + restrict_self              │
│  5. SELinux         ── transizione a myapp_t (policy sistema)│
│  6. seccomp         ── filtro libseccomp (ultimo)           │
│  7. BPF LSM         ── hook kernel (estensione, TBD)        │
│                                                             │
│  Dopo ogni passo: verifica (probe) ── fail-closed           │
└─────────────────────────┬───────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────┐
│              APPLICAZIONE SANDBOXATA (esecuzione)           │
└─────────────────────────────────────────────────────────────┘
```

## 7. I tre livelli del sistema

Il sistema si articola in tre livelli principali.

### 7.1 Policy engine: parser e validatore

Il policy engine legge il file YAML, costruisce una rappresentazione intermedia tipizzata (`struct Policy`) e valida i requisiti prima di qualsiasi operazione sul kernel.

La validazione controlla:

- **Coerenza interna:** ad esempio, un percorso non può essere contemporaneamente autorizzato in scrittura e negato.
- **Supporto dei backend:** ad esempio, `time: true` deve essere rifiutato se la versione di `bubblewrap` utilizzata non espone il supporto richiesto. Nel caso verificato, `bubblewrap 0.11.0` non espone `--unshare-time`, come rilevato con `probe_ns`.
- **Presenza dei prerequisiti:** ad esempio, `no_new_privs` deve essere richiesto quando Landlock o Seccomp sono obbligatori e il processo non dispone di privilegi alternativi.

### 7.2 Launcher: orchestrazione dei meccanismi

Il launcher non è una semplice sequenza di chiamate: è l'orchestratore che legge la policy, ne verifica la validità e applica i controlli nell'ordine corretto, adottando una strategia **fail-closed**.

La sequenza prevista è:

1. `no_new_privs` — prerequisito per Landlock e Seccomp;
2. namespaces — tramite `bubblewrap`;
3. capabilities — rimozione dei privilegi non necessari;
4. Landlock;
5. SELinux — transizione di dominio;
6. Seccomp — applicato dopo il completamento del setup;
7. BPF LSM — estensione sperimentale.

L'ordine effettivo dovrà rispettare le dipendenze tecniche dei singoli backend e dovrà essere verificato sperimentalmente, soprattutto per la transizione SELinux e il caricamento di BPF LSM.

### 7.3 Verifica e fail-closed: ruolo delle sonde

Dopo l'applicazione dei controlli, il launcher esegue sonde per confermare che le protezioni siano attive.

Se un controllo dichiarato obbligatorio fallisce, il launcher **non deve avviare l'applicazione**. La semplice assenza di errori durante la configurazione non è sufficiente: occorre verificare il comportamento effettivo dei controlli.

## 8. Risultati raggiunti

Sono stati scritti e testati otto programmi di verifica, che coprono i meccanismi principali e alcuni vettori laterali.

| Programma | Cosa verifica | Risultato |
|---|---|---|
| `landlock_abi` | Presenza e ABI di Landlock | ABI 7 |
| `probe0` | Stato del processo: `no_new_privs`, Seccomp, capabilities e SELinux | Baseline: `no_new_privs=0`, `seccomp_mode=0`, `capeff=0`, `capbnd` pieno, `unconfined_t` |
| `probe_ns` | Isolamento dei namespace | Fuori da `bubblewrap`: tutti condivisi. Dentro `bubblewrap`: 7 isolati, `time` condiviso |
| `seccomp_test` | Blocco effettivo di una syscall | `mkdir` bloccata con `EPERM` dopo `seccomp_load` |
| `landlock_test` | Blocco effettivo di un accesso al filesystem | Accesso a `/tmp/landlock_restricted` negato con `EACCES` |
| `suid_test` | Blocco dell'escalation SUID con `no_new_privs` | Senza `no_new_privs`: `euid=0`; con `no_new_privs`: `euid=1000` |
| `nice_test` | Effetto delle capabilities sui limiti di priorità | Da nice `0` a `10`: consentito; da `10` a `-10`: negato con `EPERM` |
| `probe_caps_full` | Quadro completo delle capabilities | `CapInh=CAP_WAKE_ALARM`, `CapPrm=0`, `CapEff=0`, `CapBnd` pieno, `CapAmb=0` |

### 8.1 Configurato non significa funzionante

Uno dei risultati più importanti è la distinzione tra un meccanismo **configurato** e un meccanismo **effettivamente funzionante**.

Ad esempio:

- `seccomp_mode=2` indica che è presente un filtro Seccomp, ma non dimostra da solo che il filtro blocchi le operazioni previste. `seccomp_test` dimostra invece il blocco effettivo di una syscall.
- Per Landlock non esiste un semplice campo in `/proc` che certifichi l'efficacia delle regole applicate. È quindi necessario un test attivo, come `landlock_test`.

Inoltre, il **policy engine è già funzionante**: il parser legge `base.yaml`, costruisce la `struct Policy` e il validatore conferma che la policy è valida. È il primo componente completo del sistema e dimostra la fattibilità della validazione preventiva.

## 9. Piano di sviluppo e prossimi passi

Il progetto è articolato in più fasi.

### Fase 1 — Meccanismi e policy engine (completata)

I meccanismi del core — namespaces, Seccomp, Landlock, capabilities e `no_new_privs` — sono stati testati tramite sonde e test attivi.

Il policy engine legge la policy YAML, costruisce la `struct Policy` e ne valida:

- struttura e forma;
- contraddizioni;
- supporto da parte dei backend;
- prerequisiti.

Questa fase costituisce la base su cui costruire il launcher.

### Fase 2 — Launcher e applicazione dei meccanismi (in corso)

Il launcher dovrà leggere la policy, applicare namespaces, capabilities, Landlock e Seccomp nell'ordine corretto, utilizzando `no_new_privs` come prerequisito, e verificare che i controlli siano effettivamente attivi.

Questo passaggio trasformerà il policy engine in un sistema di sandboxing operativo.

### Fase 3 — SELinux nel backend (futura)

SELinux è parte integrante del backend, non un'estensione opzionale. La scelta di Fedora rispetto ad altre distribuzioni è motivata anche dall'integrazione nativa di SELinux in modalità enforcing.

Il launcher dovrà:

- gestire la transizione di dominio verso `myapp_t`;
- utilizzare una policy di sistema configurata, ad esempio, con `typebounds` o `nnp_transition`;
- verificare che il contesto SELinux del processo sia effettivamente cambiato.

BPF LSM, invece, è l'estensione sperimentale: sarà sviluppato dopo la prima campagna di test, quando i dati permetteranno di individuare una lacuna residua da affrontare.

### Fase 4 — Test su applicazioni reali e policy per categoria (futura)

Con il launcher completo — namespaces, Landlock, Seccomp, capabilities e SELinux — si testeranno applicazioni reali in due scenari:

1. comportamento corretto dell'applicazione;
2. comportamento malevolo, simulando un'applicazione compromessa.

Le categorie inizialmente individuate sono:

- lettore PDF;
- terminale;
- browser.

Sono ancora da definire le tipologie di test, le misurazioni e le metriche. Tra gli aspetti da valutare:

- efficacia delle protezioni;
- compatibilità delle applicazioni;
- overhead introdotto;
- mappatura dei risultati rispetto a MITRE ATT&CK.

### Fase 4a — Policy per applicazioni Electron

Questa attività è prevista in concomitanza con i primi test sulle applicazioni native.

Le applicazioni Electron (ad esempio Teams, WhatsApp e Slack) includono un sandbox interno basato su Chromium, che utilizza user namespace non privilegiati e Seccomp.

Se la sandbox esterna applica restrizioni troppo aggressive — ad esempio blocca `unshare` tramite Seccomp o nasconde `/proc` tramite Landlock — il sandbox interno può fallire e l'applicazione può terminare in modo anomalo o avviarsi in modalità degradata.

**Sandboxare un'applicazione che possiede già un sandbox è quindi un problema di composizione, non una semplice operazione di restrizione.**

La scelta progettuale è adottare:

- una policy predefinita restrittiva per tutte le applicazioni;
- una policy specifica per Electron;
- una conferma esplicita dell'utente all'avvio, secondo un modello simile a quello di Flatpak, in cui vengono mostrati i permessi richiesti.

La policy Electron dovrebbe consentire, nei limiti necessari:

- user namespace non privilegiati, evitando di bloccarne l'utilizzo tramite Seccomp;
- accesso a `/proc`, necessario ad alcune funzionalità del sandbox Chromium, ad esempio `/proc/self`;
- accesso limitato al D-Bus di sessione, ad esempio per `org.freedesktop.Notifications`;
- accesso a X11 o Wayland per l'interfaccia grafica.

Questo consentirebbe di ottenere un primo risultato completo e documentare quali applicazioni richiedono permessi aggiuntivi e per quali motivi.

### Fase 4b — Valutazione di test con malware e LLM reali

Come possibili estensioni, da valutare con attenzione, sono previsti:

- **Test con un LLM:** ad esempio un agente incaricato di tentare di uscire dalla sandbox. È un caso d'uso attuale; diversi progetti utilizzano già combinazioni di `bubblewrap`, Landlock e Seccomp per isolare agenti AI.
- **Test con malware reale:** attività più delicata, da svolgere esclusivamente in una VM isolata, con snapshot e monitoraggio. La sua fattibilità e il suo valore sperimentale dovranno essere valutati con cautela.

### Fase 5 — Portabilità (a conclusione del progetto)

La policy sarà testata anche su distribuzioni Linux differenti.

Le prime candidate sono distribuzioni RHEL-like, come Rocky Linux, AlmaLinux e CentOS Stream, che offrono un'integrazione nativa con SELinux.

Su Ubuntu e Debian il sistema predefinito è generalmente AppArmor; SELinux può essere installato manualmente. Di conseguenza, una campagna di portabilità che includa SELinux è più direttamente confrontabile su distribuzioni RHEL-like.

### Obiettivo finale — Trasparenza per l'utente

L'obiettivo conclusivo, ancora da approfondire, è realizzare un sistema il più possibile **trasparente per l'utente**.

La trasparenza potrebbe essere ottenuta attraverso:

- policy predefinite per categoria di applicazione, ad esempio `pdf_reader`, `terminal`, `browser` ed `electron`;
- wrapper associati ai file `.desktop`, in modo da avviare automaticamente l'applicazione tramite il launcher.

L'ipotesi attuale è evitare l'utilizzo di portali che richiedano un demone privilegiato aggiuntivo nella Trusted Computing Base (TCB).

## 10. Posizionamento dei file e protezione dei componenti fidati

Durante lo sviluppo il codice risiede nella home dell'utente, soluzione comoda per lavorare e sperimentare.

In un sistema reale, tuttavia, il launcher e le policy non dovrebbero trovarsi in una directory modificabile dall'applicazione sandboxata. Un processo compromesso eseguito con i normali privilegi dell'utente potrebbe infatti modificare i file presenti nella sua home. Se launcher o policy fossero collocati lì, l'attaccante potrebbe alterarli e compromettere il sistema di protezione.

In base al principio di **antimanomissione** (tamper resistance), discusso anche nel capitolo 2 di Jaeger, i componenti fidati dovrebbero risiedere in percorsi controllati dall'amministratore:

- `/usr/local/bin/` — per il launcher;
- `/etc/<nome>/` — per le policy.

Questa separazione sarà parte della futura fase amministrativa del launcher e dovrà essere considerata nella progettazione.

## 11. Soluzioni esistenti da analizzare

Le seguenti soluzioni sono state individuate come riferimenti da studiare, confrontando architettura, meccanismi, vantaggi e limiti:

- **Flatpak**
- **tpt-linux-sandbox**

Per ciascuna soluzione sarà utile documentare:

- architettura e componenti principali;
- meccanismi di isolamento utilizzati;
- modello di gestione delle policy;
- privilegi richiesti e superficie della Trusted Computing Base;
- vantaggi, limiti e differenze rispetto al progetto.

---

## 12. Verifiche e punti ancora aperti

I seguenti elementi sono da completare o chiarire durante lo sviluppo:

- [ ] Documentare il comando e l'esito della verifica degli user namespace.
- [ ] Verificare la disponibilità degli hook LSM necessari a BPF LSM.
- [ ] Definire il modello di caricamento e gestione del programma BPF LSM.
- [ ] Verificare sperimentalmente l'interazione tra transizione SELinux e capabilities.
- [ ] Stabilire se modificare la modalità Lockdown per gli esperimenti e motivare la scelta.
- [ ] Definire le metriche della campagna di test su applicazioni reali.
- [ ] Definire in modo preciso le policy per le categorie di applicazioni.
- [ ] Analizzare Flatpak e `tpt-linux-sandbox` con un confronto strutturato.
- [ ] Definire la gestione amministrativa di launcher e policy installati in percorsi protetti.


## 13. Comandi per compilazione ed esecuzione

### Policy (directory src/ e policies/)

#### 1. Compilazione Makefile e creazione file oggetto dei programmi c della directory src/
make clean

make

#### 2. Compilazione e creazione dell'eseguibile "launcher" dal parser, validatore e main
gcc -Wall -Wextra -Wpedantic -std=c11 main.c policy_parser.c policy_validator.c policy_free.c -o launcher -lyaml

#### 3. Esecuzione: legge la policy YAML, la valida e stampa il risultato
./launcher ../policies/base.yaml


### Sonde e test (directory tools/ e tests/)

#### 1. Compilazione ed esecuzione delle sonde
- gcc -Wall -Wextra -Wpedantic -std=c11 landlock_abi.c -o landlock_abi

  ./landlock_abi

- gcc -Wall -Wextra -Wpedantic -std=c11 probe0.c -o probe0

  ./probe0

- gcc -Wall -Wextra -Wpedantic -std=c11 probe_ns.c -o probe_ns

  ./probe_ns --capture mia_baseline.txt

  ./probe_ns --compare mia_baseline.txt

#### 2. Compilazione ed esecuzione dei test attivi
- gcc -Wall -Wextra -Wpedantic -std=c11 seccomp_test.c -o seccomp_test $(pkg-config --cflags --libs libseccomp)

 ./seccomp_test

- gcc -Wall -Wextra -Wpedantic -std=c11 landlock_test.c -o landlock_test

 ./landlock_test

- gcc -Wall -Wextra -Wpedantic -std=c11 suid_helper.c -o suid_helper

  ./suid_helper

- gcc -Wall -Wextra -Wpedantic -std=c11 suid_test.c -o suid_test

  ./suid_test

- gcc -Wall -Wextra -Wpedantic -std=c11 suid_helper.c -o suid_helper
gcc -Wall -Wextra -Wpedantic -std=c11 suid_test.c -o suid_test
sudo chown root:root suid_helper
sudo chmod 4755 suid_helper

  ./suid_test

- gcc -Wall -Wextra -Wpedantic -std=c11 nice_test.c -o nice_test

  ./nice_test

- gcc -Wall -Wextra -Wpedantic -std=c11 probe_caps_full.c -o probe_caps_full

  ./probe_caps_full

## 14. File nella directory principale

- **`README.md`** — documento generale del progetto: descrive il modello di minaccia, i meccanismi studiati, lo stato delle fasi e gli obiettivi futuri. Le descrizioni dei file nelle sottodirectory sono raccolte nei rispettivi README locali.
- **`.gitignore`** — indica a Git quali eseguibili, file oggetto e output temporanei non includere nel repository; mantiene invece tracciabili le note testuali presenti in `notes/`.
