#include <stdio.h>
#include <string.h>
#include "policy.h"

/* Parse, validate, and display a policy without applying sandbox controls. */
int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <policy.yaml>\n", argv[0]);
        return 1;
    }

    struct Policy p;
    int rc = parse_policy(argv[1], &p);
    if (rc != POLICY_OK) {
        fprintf(stderr, "Parse failed (rc=%d)\n", rc);
        return 1;
    }

    printf("=== Policy ===\n");
    printf("version: %s\n", p.version ? p.version : "(null)");
    printf("description: %s\n", p.description ? p.description : "(null)");
    printf("category: %s\n", p.category ? p.category : "(null)");

    printf("\n=== Namespaces ===\n");
    printf("mnt=%d pid=%d net=%d ipc=%d uts=%d user=%d cgroup=%d time=%d\n", p.namespaces.mnt, p.namespaces.pid, p.namespaces.net, p.namespaces.ipc, p.namespaces.uts, p.namespaces.user, p.namespaces.cgroup, p.namespaces.time);

    printf("\n=== Filesystem ===\n");
    printf("handled_operations: %zu\n", p.filesystem.handled_operations_count);
    for (size_t i = 0; i < p.filesystem.handled_operations_count; i++)
        printf("  op[%zu]=%d\n", i, p.filesystem.handled_operations[i]);
    printf("write: %zu\n", p.filesystem.write_count);
    for (size_t i = 0; i < p.filesystem.write_count; i++)
        printf("  write[%zu]=%s\n", i, p.filesystem.write[i]);
    printf("read: %zu\n", p.filesystem.read_count);
    for (size_t i = 0; i < p.filesystem.read_count; i++)
        printf("  read[%zu]=%s\n", i, p.filesystem.read[i]);
    printf("deny: %zu\n", p.filesystem.deny_count);
    for (size_t i = 0; i < p.filesystem.deny_count; i++)
        printf("  deny[%zu]=%s\n", i, p.filesystem.deny[i]);

    printf("\n=== Syscalls ===\n");
    printf("profile: %d\n", p.syscalls.profile);
    printf("allow: %zu\n", p.syscalls.allow_count);
    for (size_t i = 0; i < p.syscalls.allow_count; i++)
        printf("  allow[%zu]=%s\n", i, p.syscalls.allow[i]);
    printf("deny: %zu\n", p.syscalls.deny_count);
    for (size_t i = 0; i < p.syscalls.deny_count; i++)
        printf("  deny[%zu]=%s\n", i, p.syscalls.deny[i]);

    printf("\n=== Capabilities ===\n");
    printf("drop: %d\n", p.capabilities.drop);

    printf("\n=== MAC ===\n");
    printf("selinux_domain: %s\n", p.mac_context.selinux_domain ? p.mac_context.selinux_domain : "(null)");
    printf("status: %d\n", p.mac_context.status);

    printf("\n=== Requirements ===\n");
    printf("fail_closed: %d\n", p.requirements.fail_closed);
    printf("mandatory: %zu\n", p.requirements.mandatory_count);
    for (size_t i = 0; i < p.requirements.mandatory_count; i++)
        printf("  mandatory[%zu]=%d\n", i, p.requirements.mandatory[i]);
    printf("order: %zu\n", p.requirements.order_count);
    for (size_t i = 0; i < p.requirements.order_count; i++)
        printf("  order[%zu]=%d\n", i, p.requirements.order[i]);

    printf("\n=== BPF LSM ===\n");
    printf("status: %d\n", p.bpf_lsm.status);
    printf("rule: %d\n", p.bpf_lsm.rule);

    printf("\n=== Validation ===\n");
    rc = validate_policy(&p);
    if (rc == POLICY_OK) {
        printf("Policy is valid\n");
    } else {
        printf("Policy is invalid (rc=%d)\n", rc);
    }

    free_policy(&p);
    return (rc == POLICY_OK) ? 0 : 1;
}
