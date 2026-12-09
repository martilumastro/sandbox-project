#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/landlock.h>

/*
 Returns the Landlock ABI version, or a negative code indicating the specific reason for its unavailability.
   > 0  ABI supported
   -1   Kernel lacks Landlock support (ENOSYS)
   -2   Landlock disabled at runtime (EOPNOTSUPP)
   -3   Other error (errno printed)
 */
/* Query the kernel for the highest Landlock ABI version it supports. */
static long landlock_abi_probe(void)
{
    errno = 0;
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi >= 0)
        return abi;

    switch (errno) {
    case ENOSYS:
        return -1;
    case EOPNOTSUPP:
        return -2;
    default:
        perror("landlock_create_ruleset");
        return -3;
    }
}

/* Print the Landlock ABI result and return failure when it is unavailable. */
int main(void)
{
    long abi = landlock_abi_probe();

    switch (abi) {
    case -1:
        fprintf(stderr, "Landlock: not supported by the kernel (ENOSYS)\n");
        return 1;
    case -2:
        fprintf(stderr, "Landlock: disabled at runtime (EOPNOTSUPP)\n");
        return 1;
    case -3:
        fprintf(stderr, "Landlock: unexpected error\n");
        return 1;
    default:
        printf("landlock_abi=%ld\n", abi);
        return 0;
    }
}
