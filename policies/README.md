# File della directory `policies/`

Questa directory contiene le policy dichiarative usate dal policy engine. Una policy descrive l'intenzione di configurazione; finché il backend non è implementato, la sua validazione non applica né dimostra l'efficacia delle restrizioni.

## `base.yaml`

È un esempio di policy di base. Dichiara namespace, operazioni e percorsi filesystem, profilo e regole Seccomp, gestione delle capability, contesto SELinux, requisiti obbligatori, ordine previsto e stato del segnaposto BPF LSM.

I campi SELinux e BPF LSM sono ancora segnaposto. Anche le sezioni filesystem e Seccomp sono dichiarazioni da collegare a un backend: la loro presenza nel file non significa che siano attive. In particolare, la semantica delle liste `read` e `deny` deve essere definita in modo compatibile con le capacità effettive di Landlock e degli altri backend prima che la policy venga applicata.
