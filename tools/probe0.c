#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

//Utility: reading a line from a file in /proc or /sys

/*
    Searches for a line starting with `prefix` within the file at `path` and returns its value (with the newline character trimmed) in `out`.
    Returns 0 if found, -1 if the file does not exist or the prefix is ​​not present.
 */
/* Read one field from a procfs or sysfs text file without truncating it. */
static int read_kv(const char *path, const char *prefix, char *out, size_t outlen)
{
    if (outlen == 0) {
        errno = EINVAL;
        return -1;
    }

    FILE *fp = fopen(path, "r");
    if (!fp){
        perror("fopen");
        return -1;
    }
    char line[512];
    size_t plen = strlen(prefix);
    int found = -1;

    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, prefix, plen) != 0)
            continue;
        const char *val = line + plen;
        while (*val == ' ' || *val == '\t')
            val++;
        size_t vlen = strcspn(val, "\n");
        if (vlen >= outlen) {
            fprintf(stderr, "%s: value exceeds output buffer\n", path);
            fclose(fp);
            return -1;
        }
        memcpy(out, val, vlen);
        out[vlen] = '\0';
        found = 0;
        break;
    }
    if (ferror(fp)) {
        perror("fgets");
        fclose(fp);
        return -1;
    }
    if (fclose(fp) == EOF) {
        perror("fclose");
        return -1;
    }
    return found;
}

/* 
    Capabilities: bitmask -> names
    Table of capability names (Linux 5.x/6.x). Index = bit. 
*/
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

#define CAP_NAMES_LEN (sizeof(cap_names) / sizeof(cap_names[0]))

/*
Prints the names of the capabilities present in the hex mask `hexmask`.
Example: "0000000000000000" -> "none"
         "00000000a80425fb" -> "CAP_CHOWN,CAP_DAC_OVERRIDE,..."
*/
/* Parse and print a capability mask, including bits unknown to this build. */
static int print_caps(const char *label, const char *hexmask)
{
    char *end = NULL;

    /*
     strtoull converts the hexadecimal string and writes a pointer to the first unconverted character into `end`. 
     This allows us to distinguish between three cases: 
     complete conversion, partial conversion, and no conversion.
     
     errno must be reset before the call, 
     because strtoull only sets it in the event of an overflow/underflow (ERANGE).
     */
    errno = 0;
    unsigned long long mask = strtoull(hexmask, &end, 16);

    /*
     Case 1: overflow or underflow. strtoull sets errno = ERANGE.
     The returned value is unreliable: 
     we report the error to stderr (for diagnostic purposes) and to stdout (as a parsable result).
    */
    if (errno == ERANGE) {
        fprintf(stderr, "%s: conversion failed for '%s' (errno=%d)\n", label, hexmask, errno);
        printf("%s=parse_error\n", label);
        return -1;
    }

    /*
     Case 2: no digits converted. `strtoull` has not consumed anything, so `end` still points to the beginning of the string (end == hexmask). 
     This case does NOT set `errno`, so it must be checked explicitly: 
     without this check, a non-numeric value would be read as "0" (a false negative).
    */
    if (end == hexmask) {
        fprintf(stderr, "%s: no hexadecimal digits in '%s'\n", label, hexmask);
        printf("%s=parse_error\n", label);
        return -1;
    }

    while (isspace((unsigned char)*end))
        end++;
    if (*end != '\0') {
        fprintf(stderr, "%s: invalid characters after hexadecimal mask: '%s'\n", label, end);
        printf("%s=parse_error\n", label);
        return -1;
    }

    /*
     Conversion successful (complete or with reported extraneous data):
     print the value in k=v format to stdout, including the hexadecimal mask and, 
     if non-zero, the list of capability names.
    */
    printf("%s=0x%llx", label, mask);
    if (mask == 0) {
        printf(" (none)\n");
        return 0;
    }
    printf(" (");

    int first = 1;
    for (size_t i = 0; i < CAP_NAMES_LEN; i++) {
        if (mask & (1ULL << i)) {
            if (!first)
                printf(",");
            printf("%s", cap_names[i]);
            first = 0;
        }
    }
    for (size_t i = CAP_NAMES_LEN; i < sizeof(mask) * 8; i++) {
        if (mask & (1ULL << i)) {
            if (!first)
                printf(",");
            printf("CAP_UNKNOWN_%zu", i);
            first = 0;
        }
    }
    printf(")\n");
    return 0;
}

/* SELinux: label + mode */
/* Report the current security label and SELinux enforcement mode if available. */
static void print_selinux(void)
{
    char label[256];
    if (read_kv("/proc/self/attr/current", "", label, sizeof(label)) == 0) {
        printf("selinux_label=%s\n", label);
    } else {
        printf("selinux_label=unavailable\n");
    }

    char enforce[8];
    if (read_kv("/sys/fs/selinux/enforce", "", enforce, sizeof(enforce)) == 0) {
        if (strcmp(enforce, "1") == 0)
            printf("selinux_mode=enforcing\n");
        else if (strcmp(enforce, "0") == 0)
            printf("selinux_mode=permissive\n");
        else
            printf("selinux_mode=unknown\n");
    } else {
        printf("selinux_mode=unavailable\n");
    }
}

/* Print the current process security state from procfs and sysfs. */
int main(void)
{
    char buf[256];
    int result = EXIT_SUCCESS;

    // /proc/self/status
    // NoNewPrivs: 0 or 1
    if (read_kv("/proc/self/status", "NoNewPrivs:", buf, sizeof(buf)) == 0 &&
        (strcmp(buf, "0") == 0 || strcmp(buf, "1") == 0))
        printf("no_new_privs=%s\n", buf);
    else {
        printf("no_new_privs=unknown\n");
        result = EXIT_FAILURE;
    }

    // Seccomp: 0=disabled, 1=strict, 2=filter
    if (read_kv("/proc/self/status", "Seccomp:", buf, sizeof(buf)) == 0 &&
        (strcmp(buf, "0") == 0 || strcmp(buf, "1") == 0 || strcmp(buf, "2") == 0)) {
        printf("seccomp_mode=%s\n", buf);
    } else {
        printf("seccomp_mode=unknown\n");
        result = EXIT_FAILURE;
    }

    const char *cap_fields[][2] = {
        {"CapInh:", "capinh"}, {"CapPrm:", "capprm"},
        {"CapEff:", "capeff"}, {"CapBnd:", "capbnd"},
        {"CapAmb:", "capamb"}
    };
    for (size_t i = 0; i < sizeof(cap_fields) / sizeof(cap_fields[0]); i++) {
        buf[0] = '\0';
        if (read_kv("/proc/self/status", cap_fields[i][0], buf, sizeof(buf)) < 0) {
            printf("%s=unknown\n", cap_fields[i][1]);
            result = EXIT_FAILURE;
        } else if (print_caps(cap_fields[i][1], buf) < 0) {
            result = EXIT_FAILURE;
        }
    }

    /* SELinux */
    print_selinux();

    return result;
}
