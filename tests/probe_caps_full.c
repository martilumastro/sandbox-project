#define _GNU_SOURCE
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <linux/capability.h>

typedef struct {
    uint64_t inheritable;
    uint64_t permitted;
    uint64_t effective;
    uint64_t bounding;
    uint64_t ambient;
} CapabilitySets;

static const char *const cap_names[] = {
    "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID",
    "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW",
    "CAP_IPC_LOCK", "CAP_IPC_OWNER", "CAP_SYS_MODULE", "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE",
    "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG",
    "CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ",
    "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE",
};

/* Parse one hexadecimal capability field and reject trailing garbage. */
static int parse_cap_line(const char *line, const char *prefix, uint64_t *out, const char *label)
{
    size_t plen = strlen(prefix);

    if (strncmp(line, prefix, plen) != 0)
        return 0;

    const char *value_start = line + plen;
    char *endptr = NULL;
    errno = 0;
    unsigned long long value = strtoull(value_start, &endptr, 16);

    if (errno == ERANGE) {
        fprintf(stderr, "%s: value out of range\n", label);
        return -1;
    }
    if (endptr == value_start) {
        fprintf(stderr, "%s: no hexadecimal digits found\n", label);
        return -1;
    }
    while (isspace((unsigned char)*endptr))
        endptr++;
    if (*endptr != '\0') {
        fprintf(stderr, "%s: invalid characters after hexadecimal value\n", label);
        return -1;
    }

    *out = (uint64_t)value;
    return 0;
}

/* Read all five capability sets from the current process status. */
static int read_capability_sets(CapabilitySets *caps){
    FILE *fd = fopen("/proc/self/status", "r");
    if(!fd){
        perror("fopen");
        return -1;
    }
    int count = 0;
    char buf[256];

    while (fgets(buf, sizeof(buf), fd) != NULL) {
        if (parse_cap_line(buf, "CapInh:", &caps->inheritable, "CapInh") == 0 && strncmp(buf, "CapInh:", 7) == 0) {
            count++;
        } else if (parse_cap_line(buf, "CapPrm:", &caps->permitted, "CapPrm") == 0 && strncmp(buf, "CapPrm:", 7) == 0) {
            count++;
        } else if (parse_cap_line(buf, "CapEff:", &caps->effective, "CapEff") == 0 && strncmp(buf, "CapEff:", 7) == 0) {
            count++;
        } else if (parse_cap_line(buf, "CapBnd:", &caps->bounding, "CapBnd") == 0 && strncmp(buf, "CapBnd:", 7) == 0) {
            count++;
        } else if (parse_cap_line(buf, "CapAmb:", &caps->ambient, "CapAmb") == 0 && strncmp(buf, "CapAmb:", 7) == 0) {
            count++;
        }
    }

    if (ferror(fd)) {
        perror("fgets");
        fclose(fd);
        return -1;
    }

    if(fclose(fd)){
        perror("fclose");
        return -1;
    }

    if(count != 5){
        fprintf(stderr, "Not all capability sets found in /proc/self/status\n");
        return -1;
    }
    printf("Mask values read successfully:\n");
    return 0;
}


/* Print known capability names and identify any bits this build cannot name. */
static void print_capabilities(const char *set_name, uint64_t mask){
    printf("%s: \n", set_name);
    printf("Mask: 0x%016llx\n", (unsigned long long)mask);
    for(size_t i = 0; i < sizeof(cap_names)/sizeof(cap_names[0]); i++){
        if(mask & (1ULL << i)){
            printf("  %s\n", cap_names[i]);
        }
    }
    for(size_t i = sizeof(cap_names)/sizeof(cap_names[0]); i < sizeof(mask) * 8; i++){
        if(mask & (1ULL << i))
            printf("  CAP_UNKNOWN_%zu (kernel capability not named by this build)\n", i);
    }
}

/* Display the complete capability state of the current process. */
int main(void){
    CapabilitySets caps;
    if(read_capability_sets(&caps) != 0){
        fprintf(stderr, "Failed to read capability sets\n");
        return EXIT_FAILURE;
    }

    print_capabilities("Inheritable", caps.inheritable);
    print_capabilities("Permitted", caps.permitted);
    print_capabilities("Effective", caps.effective);
    print_capabilities("Bounding", caps.bounding);
    print_capabilities("Ambient", caps.ambient);

    return EXIT_SUCCESS;
}
