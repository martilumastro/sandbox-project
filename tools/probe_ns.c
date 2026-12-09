
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <ctype.h>
#include <stdint.h>
#include <inttypes.h>

typedef enum {
    UNKNOWN = 0,
    SHARED,
    ISOLATED,
    UNAVAILABLE,
    ERROR
} NamespaceState;

typedef struct {
    char name[7];
    dev_t st_dev;
    ino_t st_ino;
    NamespaceState state;
    dev_t baseline_dev;
    ino_t baseline_ino;
    int baseline_available;
} NamespaceInfo;

NamespaceInfo namespaces[] = {
    {"mnt", 0, 0, UNAVAILABLE, 0, 0, 0},
    {"pid", 0, 0, UNAVAILABLE, 0, 0, 0},
    {"net", 0, 0, UNAVAILABLE, 0, 0, 0},
    {"ipc", 0, 0, UNAVAILABLE, 0, 0, 0},
    {"uts", 0, 0, UNAVAILABLE, 0, 0, 0},
    {"user", 0, 0, UNAVAILABLE, 0, 0, 0},
    {"cgroup", 0, 0, UNAVAILABLE, 0, 0, 0},
    {"time", 0, 0, UNAVAILABLE, 0, 0, 0}
};

/* Read the current process's namespace inode IDs from procfs. */
static void collect_namespaces(NamespaceInfo *ns_info, size_t count) {
    char path[256];
    struct stat st;

    for (size_t i = 0; i < count; i++) {

        snprintf(path, sizeof(path), "/proc/self/ns/%s", ns_info[i].name);

        if (stat(path, &st) == 0) {

            ns_info[i].st_dev = st.st_dev;
            ns_info[i].st_ino = st.st_ino;
            ns_info[i].state = UNKNOWN;

        } else {

            int err = errno;

            if (err == ENOENT) {
                ns_info[i].state = UNAVAILABLE;
            } else {
                ns_info[i].state = ERROR;
            }
            fprintf(stderr, "Namespace %s: %s\n", ns_info[i].name, strerror(err));
        }
    }
}

static int save_baseline(const char *filename, NamespaceInfo *ns_info, size_t count) {
    /*
    Saves one row per namespace: <name> available <st_dev> <st_ino>, or
    <name> unavailable. Keeping availability avoids treating a missing namespace
    as the valid inode pair 0,0 during a later comparison.
     Why use uintmax_t and %ju? The types st_dev and st_ino (dev_t, ino_t) vary in size across different architectures.
     Serializing them as unsigned long works on x86_64 but is not portable.
     uintmax_t is the largest available integer type, and %ju is the corresponding format specifier; this combination is portable across any platform.
     Returns 0 on success, -1 on error.
     */
    int fd = open(filename, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        perror("open baseline");
        return -1;
    }
    if (fchmod(fd, 0600) < 0) {
        perror("fchmod baseline");
        close(fd);
        return -1;
    }
    FILE *fp = fdopen(fd, "w");
    if (fp == NULL) {
        perror("fdopen baseline");
        close(fd);
        return -1;
    }

    for (size_t i = 0; i < count; i++) {
        int rc;
        if (ns_info[i].state == UNAVAILABLE) {
            rc = fprintf(fp, "%s unavailable\n", ns_info[i].name);
        } else if (ns_info[i].state == UNKNOWN) {
            rc = fprintf(fp, "%s available %ju %ju\n", ns_info[i].name, (uintmax_t)ns_info[i].st_dev, (uintmax_t)ns_info[i].st_ino);
        } else {
            fprintf(stderr, "Cannot capture baseline for namespace %s\n", ns_info[i].name);
            fclose(fp);
            return -1;
        }
        if (rc < 0) {
            perror("fprintf");
            fclose(fp);
            return -1;
        }
    }

    if (fclose(fp) == EOF) {
        perror("fclose");
        return -1;
    }
    return 0;
}



/* Move a baseline parser cursor past whitespace. */
static void skip_space(char **cursor)
{
    while (isspace((unsigned char)**cursor))
        (*cursor)++;
}

/* Read one bounded, whitespace-delimited token from a baseline row. */
static int parse_token(char **cursor, char *out, size_t out_size)
{
    skip_space(cursor);
    char *start = *cursor;
    while (**cursor != '\0' && !isspace((unsigned char)**cursor))
        (*cursor)++;
    size_t length = (size_t)(*cursor - start);
    if (length == 0 || length >= out_size)
        return -1;
    memcpy(out, start, length);
    out[length] = '\0';
    return 0;
}

/* Parse an unsigned decimal identifier and reject overflow or invalid input. */
static int parse_uintmax(char **cursor, uintmax_t *out)
{
    skip_space(cursor);
    if (**cursor < '0' || **cursor > '9')
        return -1;
    errno = 0;
    char *end = NULL;
    uintmax_t value = strtoumax(*cursor, &end, 10);
    if (errno == ERANGE || end == *cursor)
        return -1;
    *cursor = end;
    *out = value;
    return 0;
}

/* Check that a parsed baseline row has no extra fields. */
static int only_space_remains(char *cursor)
{
    skip_space(&cursor);
    return *cursor == '\0';
}

/* Load and validate a baseline before comparing namespace IDs. */
static int load_baseline(const char *filename, NamespaceInfo *ns_info, size_t count)
{
    char line[128];
    FILE *fp = fopen(filename, "r");
    if (fp == NULL) {
        perror("fopen");
        return -1;
    }

    for (size_t i = 0; i < count; i++) {
        char name[7];
        char availability[16];
        uintmax_t dev = 0;
        uintmax_t ino = 0;
        char *cursor;

        if (fgets(line, sizeof(line), fp) == NULL) {
            fprintf(stderr, "Baseline is missing row %zu\n", i + 1);
            fclose(fp);
            return -1;
        }
        if (strchr(line, '\n') == NULL && !feof(fp)) {
            fprintf(stderr, "Baseline row %zu is too long\n", i + 1);
            fclose(fp);
            return -1;
        }

        cursor = line;
        if (parse_token(&cursor, name, sizeof(name)) < 0 || parse_token(&cursor, availability, sizeof(availability)) < 0 || strcmp(name, ns_info[i].name) != 0) {
            fprintf(stderr, "Invalid baseline row %zu\n", i + 1);
            fclose(fp);
            return -1;
        }

        if (strcmp(availability, "unavailable") == 0) {
            if (!only_space_remains(cursor)) {
                fprintf(stderr, "Unexpected fields in unavailable baseline row %zu\n", i + 1);
                fclose(fp);
                return -1;
            }
            ns_info[i].baseline_available = 0;

        } else if (strcmp(availability, "available") == 0) {
            if (parse_uintmax(&cursor, &dev) < 0 || parse_uintmax(&cursor, &ino) < 0 || !only_space_remains(cursor)) {
                fprintf(stderr, "Invalid namespace identifiers in baseline row %zu\n", i + 1);
                fclose(fp);
                return -1;
            }
            dev_t dev_value = (dev_t)dev;
            ino_t ino_value = (ino_t)ino;

            if ((uintmax_t)dev_value != dev || (uintmax_t)ino_value != ino) {
                fprintf(stderr, "Namespace identifiers out of range in baseline row %zu\n", i + 1);
                fclose(fp);
                return -1;
            }
            ns_info[i].baseline_dev = dev_value;
            ns_info[i].baseline_ino = ino_value;
            ns_info[i].baseline_available = 1;

        } else {
            fprintf(stderr, "Unknown availability state in baseline row %zu\n", i + 1);
            fclose(fp);
            return -1;
        }
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (!only_space_remains(line)) {
            fprintf(stderr, "Unexpected extra data in baseline file\n");
            fclose(fp);
            return -1;
        }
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
    return 0;
}

/* Classify each current namespace ID against the captured baseline. */
static void compare_namespaces(NamespaceInfo *ns_info, size_t count){
    // For each element in the array:
    // 1. If state is UNAVAILABLE or ERROR, leave it unchanged and proceed to the next.
    // 2. Compare st_dev with baseline_dev and st_ino with baseline_ino.
    // 3. If both match, assign SHARED.
    // 4. If at least one is different, assign ISOLATED.
    
    for(size_t i = 0; i < count; i++){
        if (ns_info[i].state == ERROR)
            continue;
        if ((ns_info[i].state == UNAVAILABLE) != (!ns_info[i].baseline_available)) {
            ns_info[i].state = ERROR;
            continue;
        }
        if (ns_info[i].state == UNAVAILABLE)
            continue;
        if(ns_info[i].st_dev == ns_info[i].baseline_dev && ns_info[i].st_ino == ns_info[i].baseline_ino)
            ns_info[i].state = SHARED;
        else
            ns_info[i].state = ISOLATED;
    }
}

/* Capture a baseline or compare the current namespace IDs against one. */
int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s --capture <filename>\n"
                        "       %s --compare <filename>\n", 
                argv[0], argv[0]);
        return EXIT_FAILURE;
    }

    size_t count = sizeof(namespaces) / sizeof(namespaces[0]);

    if (strcmp(argv[1], "--capture") == 0) {

        collect_namespaces(namespaces, count);
        printf("Namespace Information:\n");

        for (size_t i = 0; i < count; i++) {
            printf("%s: ", namespaces[i].name);

            switch (namespaces[i].state) {
                case UNKNOWN:
                    printf("Available (dev: %ju, ino: %ju)\n", (uintmax_t)namespaces[i].st_dev, (uintmax_t)namespaces[i].st_ino);
                    break;
                case SHARED:
                    printf("Shared\n");
                    break;
                case ISOLATED:
                    printf("Different namespace ID\n");
                    break;
                case UNAVAILABLE:
                    printf("Unavailable\n");
                    break;
                case ERROR:
                    printf("Error retrieving information\n");
                    break;
            }
        }

        for (size_t i = 0; i < count; i++) {
            if (namespaces[i].state == ERROR) {
                fprintf(stderr, "Cannot capture namespace %s reliably\n", namespaces[i].name);
                return EXIT_FAILURE;
            }
        }

        if (save_baseline(argv[2], namespaces, count) != 0) {
            fprintf(stderr, "Failed to save baseline to %s\n", argv[2]);
            return EXIT_FAILURE;
        }

        printf("Baseline saved to %s\n", argv[2]);

    } else if (strcmp(argv[1], "--compare") == 0) {

        collect_namespaces(namespaces, count);

        if (load_baseline(argv[2], namespaces, count) != 0) {
            fprintf(stderr, "Failed to load baseline from %s\n", argv[2]);
            return EXIT_FAILURE;
        }

        compare_namespaces(namespaces, count);
        printf("Namespace comparison:\n");

        for (size_t i = 0; i < count; i++) {
            printf("%s: ", namespaces[i].name);

            switch (namespaces[i].state) {
                case SHARED:
                    printf("Shared\n");
                    break;
                case ISOLATED:
                    printf("Different namespace ID\n");
                    break;
                case UNAVAILABLE:
                    printf("Unavailable\n");
                    break;
                case ERROR:
                    printf("Error retrieving information\n");
                    break;
                case UNKNOWN:
                    printf("Unknown\n");
                    break;
            }
        }

        for (size_t i = 0; i < count; i++) {
            if (namespaces[i].state == ERROR) {
                fprintf(stderr, "Namespace %s could not be compared reliably\n", namespaces[i].name);
                return EXIT_FAILURE;
            }
        }

    } else {
        fprintf(stderr, "Unknown option: %s\n", argv[1]);
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
