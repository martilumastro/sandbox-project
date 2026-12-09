#define _GNU_SOURCE

#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#define TEST_FS_ACCESS (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | \
                        LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_FILE | \
                        LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_MAKE_DIR | \
                        LANDLOCK_ACCESS_FS_MAKE_REG)

/* Query the Landlock ABI supported by the running kernel. */
static int get_landlock_abi(void){
    int val = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if(val < 0){
        fprintf(stderr, "landlock_create_ruleset(): %s\n", strerror(errno));
        return -1;
    }
    return val;
}

/* Create a ruleset that handles the filesystem operations under test. */
static int create_ruleset(void){
    struct landlock_ruleset_attr ruleset_attr = {0};
    ruleset_attr.handled_access_fs = TEST_FS_ACCESS;

    int fd = syscall(SYS_landlock_create_ruleset, &ruleset_attr, sizeof(ruleset_attr), 0);
    if(fd < 0){
        fprintf(stderr, "landlock_create_ruleset(): %s\n", strerror(errno));
        return -1;
    }
    return fd;
}


/* Grant the test operations beneath one directory. */
static int add_path_rule(int ruleset_fd, const char *path){
    int dir_fd = open(path, O_PATH | O_CLOEXEC);
    if(dir_fd < 0){
        perror("open");
        return -1;
    }
    struct landlock_path_beneath_attr path_attr = {0};
    path_attr.allowed_access = TEST_FS_ACCESS;
    path_attr.parent_fd = dir_fd;
    int ret = syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &path_attr, 0);
    if(ret < 0){
        fprintf(stderr, "landlock_add_rule(): %s\n", strerror(errno));
        close(dir_fd);
        return -1;
    }
    if(close(dir_fd) < 0){
        perror("close");
        return -1;
    }
    return 0;
}


/* Enable no_new_privs and apply the Landlock ruleset to this process. */
static int apply_ruleset(int ruleset_fd){
    if(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0){
        fprintf(stderr, "prctl(PR_SET_NO_NEW_PRIVS): %s\n", strerror(errno));
        return -1;
    }
    if(syscall(SYS_landlock_restrict_self, ruleset_fd, 0) < 0){
        fprintf(stderr, "landlock_restrict_self(): %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

/* Verify file creation is allowed or denied at the requested path. */
static int test_access(const char *path, int should_succeed){
    /*
     * Removing a residual file from a previous run.
     * If the file does not exist, unlink fails with ENOENT; this is a normal occurrence, not an error, so the return value is ignored.
     * This makes the test re-runnable without requiring manual cleanup of /tmp between runs.
     */
    unlink(path);

    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if(fd < 0){
        int saved_errno = errno;

        if(!should_succeed && saved_errno == EACCES){
            printf("Access correctly denied: %s\n", path);
            return 0;
        }

        fprintf(stderr, "Unexpected open() failure: %s\n", strerror(saved_errno));
        return -1;
    }

    if(close(fd) <0){
        perror("close");
        return -1;
    }

    if(should_succeed){
        printf("Successfully created file: %s\n", path);
    } else {
        fprintf(stderr, "Unexpectedly created file: %s\n", path);
        if(unlink(path) < 0){
            perror("unlink");
        }
        return -1;
    }
    
    if (unlink(path) < 0) {
        fprintf(stderr, "Warning: failed to remove %s: %s\n", path, strerror(errno));
    }

    return 0;
}

/* Create a known file before restricting the child process. */
static int create_marker_file(const char *path)
{
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        perror("create marker file");
        return -1;
    }
    const char marker = 'x';
    if (write(fd, &marker, sizeof(marker)) != sizeof(marker)) {
        perror("write marker file");
        close(fd);
        return -1;
    }
    if (close(fd) < 0) {
        perror("close marker file");
        return -1;
    }
    return 0;
}

/* Verify file contents can be read only beneath the allowed directory. */
static int test_read_file(const char *path, int should_succeed)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int saved_errno = errno;
        if (!should_succeed && saved_errno == EACCES) {
            printf("File read correctly denied: %s\n", path);
            return 0;
        }
        fprintf(stderr, "Unexpected file read failure for %s: %s\n",
                path, strerror(saved_errno));
        return -1;
    }

    char marker = '\0';
    ssize_t bytes_read = read(fd, &marker, sizeof(marker));
    int close_result = close(fd);
    if (bytes_read != 1 || marker != 'x' || close_result < 0) {
        fprintf(stderr, "Could not verify marker contents for %s\n", path);
        return -1;
    }
    if (!should_succeed) {
        fprintf(stderr, "Unexpectedly read restricted file: %s\n", path);
        return -1;
    }
    printf("File read correctly allowed: %s\n", path);
    return 0;
}

/* Verify directory entries can be read only beneath the allowed directory. */
static int test_read_directory(const char *path, int should_succeed)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        int saved_errno = errno;
        if (!should_succeed && saved_errno == EACCES) {
            printf("Directory read correctly denied: %s\n", path);
            return 0;
        }
        fprintf(stderr, "Unexpected directory open failure for %s: %s\n",
                path, strerror(saved_errno));
        return -1;
    }

    DIR *dir = fdopendir(fd);
    if (dir == NULL) {
        perror("fdopendir");
        close(fd);
        return -1;
    }
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL)
        ;
    int read_errno = errno;
    if (closedir(dir) < 0) {
        perror("closedir");
        return -1;
    }

    if (!should_succeed && read_errno == EACCES) {
        printf("Directory read correctly denied: %s\n", path);
        return 0;
    }
    if (read_errno != 0) {
        fprintf(stderr, "Directory read failed for %s: %s\n", path, strerror(read_errno));
        return -1;
    }
    if (!should_succeed) {
        fprintf(stderr, "Unexpectedly read restricted directory: %s\n", path);
        return -1;
    }
    printf("Directory read correctly allowed: %s\n", path);
    return 0;
}

/* Apply Landlock in the child and check allowed and restricted paths. */
static int run_landlock_test(const char *landlock_allowed,
                             const char *write_allowed_file,
                             const char *write_restricted_file,
                             const char *read_allowed_file,
                             const char *read_restricted_file,
                             const char *read_allowed_dir,
                             const char *read_restricted_dir)
{
    int abi_version = get_landlock_abi();
    if(abi_version < 0)
        return -1;
    printf("Landlock ABI version: %d\n", abi_version);

    int fd = create_ruleset();
    if(fd < 0)
        return -1;
    printf("Landlock ruleset created with fd: %d\n", fd);

    if(add_path_rule(fd, landlock_allowed) < 0) {
        close(fd);
        return -1;
    }

    if(apply_ruleset(fd) < 0) {
        close(fd);
        return -1;
    }
    printf("Landlock ruleset applied successfully\n");

    int result = 0;
    if(test_access(write_allowed_file, 1) < 0)
        result = -1;
    if(test_access(write_restricted_file, 0) < 0)
        result = -1;
    if(test_read_file(read_allowed_file, 1) < 0)
        result = -1;
    if(test_read_file(read_restricted_file, 0) < 0)
        result = -1;
    if(test_read_directory(read_allowed_dir, 1) < 0)
        result = -1;
    if(test_read_directory(read_restricted_dir, 0) < 0)
        result = -1;

    if(close(fd) < 0){
        perror("close");
        result = -1;
    }

    return result;
}

/* Remove all test data from the unrestricted parent process. */
static int cleanup_test_paths(const char *root, const char *allowed_dir,
                              const char *restricted_dir,
                              const char *write_allowed_file,
                              const char *write_restricted_file,
                              const char *read_allowed_file,
                              const char *read_restricted_file)
{
    int result = 0;
    if (unlink(write_allowed_file) < 0 && errno != ENOENT) {
        perror("unlink allowed write test file");
        result = -1;
    }
    if (unlink(write_restricted_file) < 0 && errno != ENOENT) {
        perror("unlink restricted write test file");
        result = -1;
    }
    if (unlink(read_allowed_file) < 0 && errno != ENOENT) {
        perror("unlink allowed read marker");
        result = -1;
    }
    if (unlink(read_restricted_file) < 0 && errno != ENOENT) {
        perror("unlink restricted read marker");
        result = -1;
    }
    if (rmdir(allowed_dir) < 0 && errno != ENOENT) {
        perror("rmdir allowed directory");
        result = -1;
    }
    if (rmdir(restricted_dir) < 0 && errno != ENOENT) {
        perror("rmdir restricted directory");
        result = -1;
    }
    if (rmdir(root) < 0 && errno != ENOENT) {
        perror("rmdir test directory");
        result = -1;
    }
    return result;
}

/* Prepare private test directories, run the restricted child, then clean up. */
int main(void){
    char root_template[] = "/tmp/landlock-test.XXXXXX";
    char *root = mkdtemp(root_template);
    if (root == NULL) {
        perror("mkdtemp");
        return EXIT_FAILURE;
    }

    char allowed_dir[PATH_MAX];
    char restricted_dir[PATH_MAX];
    char write_allowed_file[PATH_MAX];
    char write_restricted_file[PATH_MAX];
    char read_allowed_file[PATH_MAX];
    char read_restricted_file[PATH_MAX];
    int n1 = snprintf(allowed_dir, sizeof(allowed_dir), "%s/allowed", root);
    int n2 = snprintf(restricted_dir, sizeof(restricted_dir), "%s/restricted", root);
    int n3 = snprintf(write_allowed_file, sizeof(write_allowed_file), "%s/write.txt", allowed_dir);
    int n4 = snprintf(write_restricted_file, sizeof(write_restricted_file), "%s/write.txt", restricted_dir);
    int n5 = snprintf(read_allowed_file, sizeof(read_allowed_file), "%s/read.txt", allowed_dir);
    int n6 = snprintf(read_restricted_file, sizeof(read_restricted_file), "%s/read.txt", restricted_dir);
    if (n1 < 0 || (size_t)n1 >= sizeof(allowed_dir) ||
        n2 < 0 || (size_t)n2 >= sizeof(restricted_dir) ||
        n3 < 0 || (size_t)n3 >= sizeof(write_allowed_file) ||
        n4 < 0 || (size_t)n4 >= sizeof(write_restricted_file) ||
        n5 < 0 || (size_t)n5 >= sizeof(read_allowed_file) ||
        n6 < 0 || (size_t)n6 >= sizeof(read_restricted_file)) {
        fprintf(stderr, "Temporary test path is too long\n");
        rmdir(root);
        return EXIT_FAILURE;
    }

    if (mkdir(allowed_dir, S_IRWXU) < 0 || mkdir(restricted_dir, S_IRWXU) < 0) {
        perror("mkdir test directory");
        cleanup_test_paths(root, allowed_dir, restricted_dir, write_allowed_file, write_restricted_file, read_allowed_file, read_restricted_file);
        return EXIT_FAILURE;
    }
    if (create_marker_file(read_allowed_file) < 0 ||
        create_marker_file(read_restricted_file) < 0) {
        cleanup_test_paths(root, allowed_dir, restricted_dir, write_allowed_file, write_restricted_file, read_allowed_file, read_restricted_file);
        return EXIT_FAILURE;
    }

    printf("Test directories created under %s\n", root);
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        cleanup_test_paths(root, allowed_dir, restricted_dir, write_allowed_file, write_restricted_file, read_allowed_file, read_restricted_file);
        return EXIT_FAILURE;
    }
    if (pid == 0) {
        int result = run_landlock_test(allowed_dir, write_allowed_file, write_restricted_file, read_allowed_file, read_restricted_file, allowed_dir, restricted_dir);
        fflush(NULL);
        _exit(result == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
    }

    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR)
            continue;
        perror("waitpid");
        cleanup_test_paths(root, allowed_dir, restricted_dir, write_allowed_file, write_restricted_file, read_allowed_file, read_restricted_file);
        return EXIT_FAILURE;
    }

    int cleanup_result = cleanup_test_paths(root, allowed_dir, restricted_dir, write_allowed_file, write_restricted_file, read_allowed_file, read_restricted_file);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != EXIT_SUCCESS || cleanup_result < 0)
        return EXIT_FAILURE;
    return EXIT_SUCCESS;
}
