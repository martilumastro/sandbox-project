#include <stdlib.h>
#include "policy.h"

/* Release all memory owned by a Policy and reset the structure. */
void free_policy(struct Policy *p)
{
    if (p == NULL)
        return;

    free(p->version);
    free(p->description);
    free(p->category);
    free(p->mac_context.selinux_domain);

    free(p->requirements.mandatory);
    free(p->requirements.order);

    free(p->filesystem.handled_operations);

    if (p->filesystem.write != NULL) {
        for (size_t i = 0; i < p->filesystem.write_count; i++)
            free(p->filesystem.write[i]);
        free(p->filesystem.write);
    }

    if (p->filesystem.read != NULL) {
        for (size_t i = 0; i < p->filesystem.read_count; i++)
            free(p->filesystem.read[i]);
        free(p->filesystem.read);
    }

    if (p->filesystem.deny != NULL) {
        for (size_t i = 0; i < p->filesystem.deny_count; i++)
            free(p->filesystem.deny[i]);
        free(p->filesystem.deny);
    }

    if (p->syscalls.allow != NULL) {
        for (size_t i = 0; i < p->syscalls.allow_count; i++)
            free(p->syscalls.allow[i]);
        free(p->syscalls.allow);
    }

    if (p->syscalls.deny != NULL) {
        for (size_t i = 0; i < p->syscalls.deny_count; i++)
            free(p->syscalls.deny[i]);
        free(p->syscalls.deny);
    }

    *p = (struct Policy){0};
}
