#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/prctl.h>

/* Display real and effective UIDs for the current process. */
static void print_ids(const char *label){
  uid_t real_uid = getuid();
  uid_t effective_uid = geteuid();

  printf("[%s] Real UID: %u\n", label, (unsigned int)real_uid);
  printf("[%s] Effective UID: %u\n", label, (unsigned int)effective_uid);
}


#include <limits.h>
#include <libgen.h>

/* Run the SUID helper and check whether it observed an effective UID change. */
static int run_helper(int expect_elevation)
{
    /* Constructs the absolute path to suid_helper based on the
     * suid_test directory, using /proc/self/exe. This allows the
     * test to be run from any directory, not just from tests/. */
    char exe_path[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
    if (len < 0) {
        perror("readlink(/proc/self/exe) failed");
        return -1;
    }
    if ((size_t)len == sizeof(exe_path) - 1) {
        fprintf(stderr, "Executable path is too long\n");
        return -1;
    }
    exe_path[len] = '\0';

    // dirname() modifies its argument: let's use a copy.
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", exe_path);
    char *base = dirname(dir);

    char helper_path[PATH_MAX];
    if (snprintf(helper_path, sizeof(helper_path), "%s/suid_helper", base) >= (int)sizeof(helper_path)) {
        fprintf(stderr, "helper path too long\n");
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork() failed");
        return -1;
    }
    if (pid == 0) {
        execl(helper_path, "suid_helper", (char *)NULL);
        perror("execl() failed");
        _exit(EXIT_FAILURE);
    }
    
    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR)
            continue;
        perror("waitpid() failed");
        return -1;
    }
    int expected_status = expect_elevation ? 2 : EXIT_SUCCESS;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != expected_status) {
        fprintf(stderr, "SUID helper reported an unexpected effective UID state\n");
        return -1;
    }
    printf("The child process reported the expected effective UID state\n");
    return 0;
}


/* Prevent the next exec from gaining privileges through the SUID bit. */
static int enable_no_new_privs(void){

  if(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0){
    perror("prctl() failed");
    return -1;
  }
  return 0;
}


/* Compare SUID behavior before and after enabling no_new_privs. */
int main(void){
    if (getuid() == 0) {
        fprintf(stderr, "Run this test as an unprivileged user to verify SUID behavior\n");
        return EXIT_FAILURE;
    }

    printf("Execution without NoNewPrivs\n");
    print_ids("Parent before NNP");
    printf("[Parent] Executing helper (the following lines are from the child):\n");
    if(run_helper(1) < 0)
        exit(EXIT_FAILURE);
    printf("Result of first execution: the helper acquired an effective UID through SUID.\n");

    printf("\nExecution with NoNewPrivs\n");
    if(enable_no_new_privs() < 0)
        exit(EXIT_FAILURE);
    printf("Successfully enabled NoNewPrivs\n");
    print_ids("Parent after NNP");
    printf("[Parent] Executing helper (the following lines are from the child):\n");
    if(run_helper(0) < 0)
        exit(EXIT_FAILURE);
    printf("Result of second execution: NoNewPrivs prevented SUID elevation.\n");

    return EXIT_SUCCESS;
}
