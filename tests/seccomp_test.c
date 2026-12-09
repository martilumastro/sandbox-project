#define _GNU_SOURCE

#include <stdlib.h>
#include <errno.h>
#include <stdio.h>
#include <limits.h>
#include <linux/seccomp.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <seccomp.h>
#include <sys/prctl.h>

/* Attempt mkdir and return errno to the caller for an exact result check. */
static int test_mkdir(const char *path, int *out_errno)
{
    if (mkdir(path, S_IRWXU) < 0) {
        *out_errno = errno;
        perror("mkdir() failed");
        return -1;
    }
    printf("Directory created successfully: %s\n", path);
    return 0;
}

/*
    The scmp_filter_ctx variable, named 'ctx', is initialized using seccomp_init(SCMP_ACT_ALLOW).
    The context is then checked:
    If it is NULL, an error message is displayed and the function returns -1.
*/
/* Install a filter that denies mkdir while allowing other syscalls. */
static int install_seccomp_filter(void){
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    if(ctx == NULL){
        fprintf(stderr, "seccomp_init(): %s\n", strerror(errno));
        return -1;
    }
   /*
        seccomp_rule_add() must add a rule with the following parameters:
        Parameter	Value
        Context	ctx
        Action	SCMP_ACT_ERRNO(EPERM)
        Syscall	SCMP_SYS(mkdir)
        Number of arguments	0
    */
    int rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(mkdir), 0);
    if(rc < 0){
        fprintf(stderr, "seccomp_rule_add(): %s\n", strerror(-rc));
        seccomp_release(ctx);
        return -1;
    }
    printf("Seccomp rule added successfully\n");

    if(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0){
        fprintf(stderr, "prctl(PR_SET_NO_NEW_PRIVS): %s\n", strerror(errno));
        seccomp_release(ctx);
        return -1;
    }
    printf("PR_SET_NO_NEW_PRIVS set successfully\n");

    /*
        seccomp_load(ctx): applies the filter to the process.
        seccomp_release(ctx): after a successful load, frees the userspace context.
        Note: this does not remove the filter from the kernel. The filter remains active.
    */
    int val = seccomp_load(ctx);
    if(val < 0){
        fprintf(stderr, "seccomp_load(): %s\n", strerror(-val));
        seccomp_release(ctx);
        return -1;
    }
    printf("Seccomp filter loaded successfully\n");
    seccomp_release(ctx);
    return 0;
}

/* Confirm the kernel reports both no_new_privs and filter mode as active. */
static int verify_filter_state(void)
{
    int no_new_privs = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    if (no_new_privs != 1) {
        if (no_new_privs < 0)
            perror("prctl(PR_GET_NO_NEW_PRIVS)");
        else
            fprintf(stderr, "NoNewPrivs is %d, expected 1\n", no_new_privs);
        return -1;
    }

    int seccomp_mode = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    if (seccomp_mode != SECCOMP_MODE_FILTER) {
        if (seccomp_mode < 0)
            perror("prctl(PR_GET_SECCOMP)");
        else
            fprintf(stderr, "Seccomp mode is %d, expected filter mode\n", seccomp_mode);
        return -1;
    }

    printf("Kernel state verified: NoNewPrivs=1, Seccomp=filter\n");
    return 0;
}

/*
    Using two test paths:
    "/tmp/seccomp_before"
    "/tmp/seccomp_after"
    The purpose is to clearly distinguish between the two attempts.

    In main():
    - a call to test_mkdir() using the first path;
    - a call to install_seccomp_filter();
    - a call to test_mkdir() using the second path.
*/

/* Compare mkdir behavior before and after installing the filter. */
int main(void){
    char temp_template[] = "/tmp/seccomp-test.XXXXXX";
    char *temp_dir = mkdtemp(temp_template);
    if (temp_dir == NULL) {
        perror("mkdtemp() failed");
        return EXIT_FAILURE;
    }

    char path_before[PATH_MAX];
    char path_after[PATH_MAX];
    int before_len = snprintf(path_before, sizeof(path_before), "%s/before", temp_dir);
    int after_len = snprintf(path_after, sizeof(path_after), "%s/after", temp_dir);
    if (before_len < 0 || (size_t)before_len >= sizeof(path_before) || after_len < 0 || (size_t)after_len >= sizeof(path_after)) {
        fprintf(stderr, "Temporary test path is too long\n");
        rmdir(temp_dir);
        return EXIT_FAILURE;
    }

    int err = 0;
    int result = EXIT_FAILURE;
    printf("Testing mkdir() before installing seccomp filter...\n");
    if(test_mkdir(path_before, &err) < 0){
        fprintf(stderr, "Failed to create directory before seccomp filter: %s\n", strerror(err));
        goto cleanup;
    }

    printf("Installing seccomp filter...\n");
    if(install_seccomp_filter() < 0){
        fprintf(stderr, "Failed to install seccomp filter\n");
        goto cleanup;
    }
    if (verify_filter_state() < 0) {
        fprintf(stderr, "Seccomp state verification failed\n");
        goto cleanup;
    }

    printf("Testing mkdir() after installing seccomp filter...\n");
    if(test_mkdir(path_after, &err) < 0){
        if(err == EPERM){
            printf("Seccomp filter is working correctly: mkdir() was blocked as expected.\n");
            result = EXIT_SUCCESS;
        } else {
            fprintf(stderr, "Unexpected result: mkdir() failed with error: %s\n", strerror(err));
        }
    } else {
        fprintf(stderr, "mkdir() succeeded after seccomp filter was installed, which is unexpected.\n");
    }

cleanup:
    if (rmdir(path_before) < 0 && errno != ENOENT)
        perror("rmdir(path_before)");
    if (rmdir(path_after) < 0 && errno != ENOENT)
        perror("rmdir(path_after)");
    if (rmdir(temp_dir) < 0 && errno != ENOENT) {
        perror("rmdir(temp_dir)");
        result = EXIT_FAILURE;
    }
    return result;
}
