# File della directory `tools/`

Questa directory contiene sonde per osservare proprietà del kernel e del processo. Le sonde riportano dati sull'ambiente in cui vengono eseguite: i risultati raccolti in WSL non sostituiscono le verifiche sull'ambiente Fedora di riferimento.

## `landlock_abi.c`

Interroga il kernel per ottenere la versione ABI Landlock disponibile. Distingue l'assenza del supporto, la disabilitazione a runtime e gli errori inattesi.

La sonda non crea regole e non dimostra che un ruleset blocchi o consenta operazioni specifiche; questo comportamento è verificato da `tests/landlock_test.c`.

## `probe0.c`

Raccoglie lo stato del processo da procfs e sysfs: `no_new_privs`, modalità Seccomp, tutti e cinque gli insiemi di capability, label di sicurezza e modalità SELinux quando disponibile. Valida le maschere esadecimali e segnala i bit capability non riconosciuti.

L'assenza dell'interfaccia SELinux viene riportata come dato non disponibile e non invalida le altre misure del processo.

## `probe_ns.c`

In modalità di acquisizione salva la disponibilità e gli identificatori dispositivo/inode dei namespace del processo. In modalità di confronto confronta tali identificatori con una baseline e distingue namespace uguali, diversi, indisponibili o non confrontabili.

Un ID diverso dimostra che il processo si trova in un'istanza di namespace diversa; da solo non prova quali risorse siano effettivamente isolate né che i controlli applicativi funzionino. Dopo cambiamenti al formato della baseline, occorre acquisirne una nuova.
