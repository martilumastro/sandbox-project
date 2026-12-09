#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#define CAP_SYS_NICE_BIT 23

static int read_effective_capabilities(uint64_t *out)
{
    FILE *status = fopen("/proc/self/status", "r");
    if (status == NULL) {
        perror("fopen(/proc/self/status)");
        return -1;
    }

    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), status) != NULL) {
        if (strncmp(line, "CapEff:", 7) != 0)
            continue;

        char *value = line + 7;
        char *end = NULL;
        errno = 0;
        unsigned long long parsed = strtoull(value, &end, 16);
        if (errno == ERANGE || end == value) {
            fprintf(stderr, "Invalid CapEff value in /proc/self/status\n");
            fclose(status);
            return -1;
        }
        while (isspace((unsigned char)*end))
            end++;
        if (*end != '\0') {
            fprintf(stderr, "Unexpected characters after CapEff value\n");
            fclose(status);
            return -1;
        }

        *out = (uint64_t)parsed;
        found = 1;
        break;
    }

    if (ferror(status)) {
        perror("fgets(/proc/self/status)");
        fclose(status);
        return -1;
    }
    if (fclose(status) == EOF) {
        perror("fclose(/proc/self/status)");
        return -1;
    }
    if (!found) {
        fprintf(stderr, "CapEff not found in /proc/self/status\n");
        return -1;
    }
    return 0;
}

/* Read the current process scheduling priority. */
static int get_nice_value(int *out)
{
    errno = 0;
    int value = getpriority(PRIO_PROCESS, 0);
    if (value == -1 && errno != 0) {
        perror("getpriority()");
        return -1;
    }
    *out = value;
    return 0;
}

/* Set a nice value and confirm the kernel applied the requested value. */
static int set_and_verify_nice(int target)
{
    if (setpriority(PRIO_PROCESS, 0, target) < 0) {
        perror("setpriority()");
        return -1;
    }

    int actual;
    if (get_nice_value(&actual) < 0)
        return -1;
    if (actual != target) {
        fprintf(stderr, "Requested nice value %d, observed %d\n", target, actual);
        return -1;
    }
    printf("nice value changed and verified: %d\n", actual);
    return 0;
}

/* Compare observed priority changes with CAP_SYS_NICE and RLIMIT_NICE. */
int main(void)
{
    uint64_t effective_caps;
    if (read_effective_capabilities(&effective_caps) < 0)
        return EXIT_FAILURE;

    struct rlimit nice_limit;
    if (getrlimit(RLIMIT_NICE, &nice_limit) < 0) {
        perror("getrlimit(RLIMIT_NICE)");
        return EXIT_FAILURE;
    }

    int initial_nice;
    if (get_nice_value(&initial_nice) < 0)
        return EXIT_FAILURE;

    int has_cap_sys_nice = (effective_caps & (UINT64_C(1) << CAP_SYS_NICE_BIT)) != 0;
    printf("Initial nice value: %d\n", initial_nice);
    printf("CapEff=0x%016llx, CAP_SYS_NICE=%s\n", (unsigned long long)effective_caps, has_cap_sys_nice ? "effective" : "not effective");
    if (nice_limit.rlim_cur == RLIM_INFINITY)
        printf("RLIMIT_NICE soft limit: infinity\n");
    else
        printf("RLIMIT_NICE soft limit: %llu\n",
               (unsigned long long)nice_limit.rlim_cur);

    int increase_target = initial_nice + 10;
    if (increase_target > 19)
        increase_target = 19;
    if (increase_target > initial_nice) {
        printf("Testing lower scheduling priority (nice %d -> %d)\n", initial_nice, increase_target);
        if (set_and_verify_nice(increase_target) < 0)
            return EXIT_FAILURE;
    } else {
        printf("No higher nice value is available from the current value\n");
    }

    int current_nice;
    if (get_nice_value(&current_nice) < 0)
        return EXIT_FAILURE;
    if (current_nice <= -20) {
        printf("No lower nice value is available to test\n");
        return EXIT_SUCCESS;
    }

    int lower_target = current_nice > -10 ? -10 : current_nice - 1;
    int expected_allowed = has_cap_sys_nice || nice_limit.rlim_cur == RLIM_INFINITY || nice_limit.rlim_cur >= (rlim_t)(20 - lower_target);
    printf("Testing higher scheduling priority (nice %d -> %d); expected %s\n", current_nice, lower_target, expected_allowed ? "allowed" : "denied");

    errno = 0;
    if (setpriority(PRIO_PROCESS, 0, lower_target) == 0) {
        int actual;
        if (get_nice_value(&actual) < 0)
            return EXIT_FAILURE;
        if (!expected_allowed || actual != lower_target) {
            fprintf(stderr, "Unexpected successful priority change: nice=%d\n", actual);
            return EXIT_FAILURE;
        }
        printf("Priority increase allowed and verified: nice=%d\n", actual);
    } else {
        int saved_errno = errno;
        if (expected_allowed || (saved_errno != EPERM && saved_errno != EACCES)) {
            fprintf(stderr, "Unexpected setpriority() failure: %s\n", strerror(saved_errno));
            return EXIT_FAILURE;
        }
        int actual;
        if (get_nice_value(&actual) < 0)
            return EXIT_FAILURE;
        if (actual != current_nice) {
            fprintf(stderr, "Nice value changed after a denied request: %d -> %d\n", current_nice, actual);
            return EXIT_FAILURE;
        }
        printf("Priority increase denied as expected; nice remains %d\n", actual);
    }

    return EXIT_SUCCESS;
}
