#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>

/* Report whether executing this helper changed the effective UID. */
int main(void){
	uid_t real_uid = getuid();
	uid_t effective_uid = geteuid();

	printf("Real UID: %u\n", (unsigned int)real_uid);
	printf("Effective UID: %u\n", (unsigned int)effective_uid);
    return effective_uid == real_uid ? EXIT_SUCCESS : 2;
}
