#include <stdio.h>
#include <string.h>
#include "policy.h"

static int is_absolute_path(const char *path)
{
    return path != NULL && path[0] == '/';
}

/* Check policy fields, contradictions, backend support, and prerequisites. */
int validate_policy(const struct Policy *p){
    if(p == NULL){
        fprintf(stderr, "Policy pointer is NULL\n");
        return POLICY_ERR_VALIDATION;
    }
    
    if (p->category != NULL && strlen(p->category) == 0) {
        fprintf(stderr, "Policy category is present but empty\n");
        return POLICY_ERR_VALIDATION;
    }
    
    // validate required fields
    if(p->version == NULL || strlen(p->version) == 0){
        fprintf(stderr, "Policy version is missing or empty\n");
        return POLICY_ERR_VALIDATION;
    }

    if(p->description == NULL || strlen(p->description) == 0){
        fprintf(stderr, "Policy description is missing or empty\n");
        return POLICY_ERR_VALIDATION;
    }

    // validate counts
    if(p->requirements.mandatory_count > 0 && p->requirements.mandatory == NULL){
        fprintf(stderr, "Mandatory requirements count is greater than 0 but the array is NULL\n");
        return POLICY_ERR_VALIDATION;
    }

    if(p->requirements.order_count > 0 && p->requirements.order == NULL){
        fprintf(stderr, "Requirements order count is greater than 0 but the array is NULL\n");
        return POLICY_ERR_VALIDATION;
    }

    if (p->requirements.mandatory_count > 0 && !p->requirements.fail_closed) {
        fprintf(stderr, "Inconsistent policy: mandatory requirements require fail_closed=true\n");
        return POLICY_ERR_VALIDATION;
    }

    if(p->filesystem.handled_operations_count > 0 && p->filesystem.handled_operations == NULL){
        fprintf(stderr, "Filesystem handled operations count is greater than 0 but the array is NULL\n");
        return POLICY_ERR_VALIDATION;
    }

    if(p->filesystem.write_count > 0 && p->filesystem.write == NULL){
        fprintf(stderr, "Filesystem write count is greater than 0 but the array is NULL\n");
        return POLICY_ERR_VALIDATION;
    }

    if(p->filesystem.read_count > 0 && p->filesystem.read == NULL){
        fprintf(stderr, "Filesystem read count is greater than 0 but the array is NULL\n");
        return POLICY_ERR_VALIDATION;
    }

    if(p->filesystem.deny_count > 0 && p->filesystem.deny == NULL){
        fprintf(stderr, "Filesystem deny count is greater than 0 but the array is NULL\n");
        return POLICY_ERR_VALIDATION;
    }

    if(p->syscalls.allow_count > 0 && p->syscalls.allow == NULL){
        fprintf(stderr, "Syscalls allow count is greater than 0 but the array is NULL\n");
        return POLICY_ERR_VALIDATION;
    }

    if(p->syscalls.deny_count > 0 && p->syscalls.deny == NULL){
        fprintf(stderr, "Syscalls deny count is greater than 0 but the array is NULL\n");
        return POLICY_ERR_VALIDATION;
    }

    // validate array contents
    for(size_t i = 0; i < p->filesystem.write_count; i++){
        if(p->filesystem.write[i] == NULL || strlen(p->filesystem.write[i]) == 0){
            fprintf(stderr, "Filesystem write path at index %zu is NULL or empty\n", i);
            return POLICY_ERR_VALIDATION;
        }
        if (!is_absolute_path(p->filesystem.write[i])) {
            fprintf(stderr, "Filesystem write path at index %zu must be absolute\n", i);
            return POLICY_ERR_VALIDATION;
        }
    }

    for(size_t i = 0; i < p->filesystem.read_count; i++){
        if(p->filesystem.read[i] == NULL || strlen(p->filesystem.read[i]) == 0){
            fprintf(stderr, "Filesystem read path at index %zu is NULL or empty\n", i);
            return POLICY_ERR_VALIDATION;
        }
        if (!is_absolute_path(p->filesystem.read[i])) {
            fprintf(stderr, "Filesystem read path at index %zu must be absolute\n", i);
            return POLICY_ERR_VALIDATION;
        }
    }

    for(size_t i = 0; i < p->filesystem.deny_count; i++){
        if(p->filesystem.deny[i] == NULL || strlen(p->filesystem.deny[i]) == 0){
            fprintf(stderr, "Filesystem deny path at index %zu is NULL or empty\n", i);
            return POLICY_ERR_VALIDATION;
        }
        if (!is_absolute_path(p->filesystem.deny[i])) {
            fprintf(stderr, "Filesystem deny path at index %zu must be absolute\n", i);
            return POLICY_ERR_VALIDATION;
        }
    }

    for(size_t i = 0; i < p->syscalls.allow_count; i++){
        if(p->syscalls.allow[i] == NULL || strlen(p->syscalls.allow[i]) == 0){
            fprintf(stderr, "Syscall allow name at index %zu is NULL or empty\n", i);
            return POLICY_ERR_VALIDATION;
        }
    }

    for(size_t i = 0; i < p->syscalls.deny_count; i++){
        if(p->syscalls.deny[i] == NULL || strlen(p->syscalls.deny[i]) == 0){
            fprintf(stderr, "Syscall deny name at index %zu is NULL or empty\n", i);
            return POLICY_ERR_VALIDATION;
        }
    }


    // validate handled operations
    
    for (size_t i = 0; i < p->filesystem.handled_operations_count; i++) {

        switch (p->filesystem.handled_operations[i]) {

            case FS_WRITE_FILE:
            case FS_REMOVE_FILE:
            case FS_REMOVE_DIR:
            case FS_MAKE_DIR:
            case FS_MAKE_REG:
                break;
            default:
                fprintf(stderr, "Invalid filesystem handled operation at index %zu\n", i);
                return POLICY_ERR_VALIDATION;
        }
    }

    // validate mandatory requirements
    for (size_t i = 0; i < p->requirements.mandatory_count; i++) {
        switch (p->requirements.mandatory[i]) {
            case REQUIREMENT_NO_NEW_PRIVS:
            case REQUIREMENT_NAMESPACE:
            case REQUIREMENT_SECCOMP:
            case REQUIREMENT_LANDLOCK:
            case REQUIREMENT_CAPABILITIES:
            case REQUIREMENT_SELINUX:
                break;
            default:
                fprintf(stderr, "Invalid mandatory requirement at index %zu\n", i);
                return POLICY_ERR_VALIDATION;
        }
    }

    //validate requirements order
    for (size_t i = 0; i < p->requirements.order_count; i++) {
        switch (p->requirements.order[i]) {
            case ORDER_NO_NEW_PRIVS:
            case ORDER_LANDLOCK:
            case ORDER_SECCOMP:
            case ORDER_NAMESPACE:
            case ORDER_CAPABILITIES:
            case ORDER_SELINUX:
                break;
            default:
                fprintf(stderr, "Invalid requirement order at index %zu\n", i);
                return POLICY_ERR_VALIDATION;
        }
    }

    // validate syscall profile
    switch (p->syscalls.profile) {
        case SYSCALL_PROFILE_MINIMAL:
        case SYSCALL_PROFILE_DEFAULT:
        case SYSCALL_PROFILE_STRICT:
        case SYSCALL_PROFILE_CUSTOM:
            break;
        default:
            fprintf(stderr, "Invalid syscall profile value\n");
            return POLICY_ERR_VALIDATION;
    }
    
    // validate capabilities drop
    switch (p->capabilities.drop) {
        case CAP_DROP_ALL:
        case CAP_DROP:
        case CAP_ALLOW:
        case CAP_SET:
        case CAP_CLEAR:
        case CAP_SET_BOUNDING:
            break;
        default:
            fprintf(stderr, "Invalid capabilities drop value\n");
            return POLICY_ERR_VALIDATION;
    }
    

    // validate MAC status
    switch (p->mac_context.status) {
        case MAC_PENDING:
        case MAC_ACTIVE:
        case MAC_INACTIVE:
        case MAC_ERROR:
        case MAC_NOT_SUPPORTED:
            break;
         default:
            fprintf(stderr, "Invalid MAC status value\n");
            return POLICY_ERR_VALIDATION;
    }
    

    // validate BPF LSM status
    switch (p->bpf_lsm.status) {
        case BPF_PENDING:
        case BPF_ACTIVE:
        case BPF_INACTIVE:
        case BPF_ERROR:
        case BPF_NOT_SUPPORTED:
            break;
        default:
            fprintf(stderr, "Invalid BPF LSM status value\n");
            return POLICY_ERR_VALIDATION;
    }

    // validate BPF LSM rule
    switch (p->bpf_lsm.rule) {
        case BPF_RULE_NONE:
        case BPF_RULE_ALLOW:
        case BPF_RULE_DENY:
        case BPF_RULE_LOG:
        case BPF_RULE_KILL:
            break;
        default:
            fprintf(stderr, "Invalid BPF LSM rule value\n");
            return POLICY_ERR_VALIDATION;
    }
    
    
    /*
    internal contradictions
    a path or a syscall cannot be simultaneosly
    permitted and denied: logical contradiction
    */
    
    // Path in write e deny contemporaneamente
    for (size_t i = 0; i < p->filesystem.write_count; i++) {
        for (size_t j = 0; j < p->filesystem.deny_count; j++) {
            if (strcmp(p->filesystem.write[i], p->filesystem.deny[j]) == 0) {
                fprintf(stderr, "Contradiction: path '%s' is both in write and deny\n", p->filesystem.write[i]);
                return POLICY_ERR_VALIDATION;
            }
        }
    }

    // Path in read e deny contemporaneamente
    for (size_t i = 0; i < p->filesystem.read_count; i++) {
        for (size_t j = 0; j < p->filesystem.deny_count; j++) {
            if (strcmp(p->filesystem.read[i], p->filesystem.deny[j]) == 0) {
                fprintf(stderr, "Contradiction: path '%s' is both in read and deny\n", p->filesystem.read[i]);
                return POLICY_ERR_VALIDATION;
            }
        }
    }

    // Syscall in allow e deny contemporaneamente
    for (size_t i = 0; i < p->syscalls.allow_count; i++) {
        for (size_t j = 0; j < p->syscalls.deny_count; j++) {
            if (strcmp(p->syscalls.allow[i], p->syscalls.deny[j]) == 0) {
                fprintf(stderr, "Contradiction: syscall '%s' is both in allow and deny\n", p->syscalls.allow[i]);
                return POLICY_ERR_VALIDATION;
            }
        }
    }
    
    /*
    backend support
    some values are syntactically valid but not supported
    by the chosen backend. They must be rajected before being applied
    */
    
    // Time namespace: bubblewrap 0.11.0 does not support it 
    if (p->namespaces.time) {
        fprintf(stderr, "Unsupported: time namespace is not supported by bubblewrap 0.11.0 (verified with probe_ns)\n");
        return POLICY_ERR_VALIDATION;
    }

    // SELinux active but empty domain (already covered above, but stated explicitly)
    if (p->mac_context.status == MAC_ACTIVE && (p->mac_context.selinux_domain == NULL || strlen(p->mac_context.selinux_domain) == 0)) {
        fprintf(stderr, "Unsupported: MAC status is active but SELinux domain is empty\n");
        return POLICY_ERR_VALIDATION;
    }

    // BPF LSM active but rule none
    if (p->bpf_lsm.status == BPF_ACTIVE && p->bpf_lsm.rule == BPF_RULE_NONE) {
        fprintf(stderr, "Unsupported: BPF LSM status is active but rule is none\n");
        return POLICY_ERR_VALIDATION;
    }
    
    /*
     prerequisites
     some mechanisms require other mechanisms to function
     if a prerequisite is missing, the policy is inconsistent
    */

    // Scan the mandatory list to see which requirements are present
    int has_no_new_privs = 0;
    int has_seccomp = 0;
    int has_landlock = 0;
    int has_selinux = 0;

    for (size_t i = 0; i < p->requirements.mandatory_count; i++) {
        switch (p->requirements.mandatory[i]) {
            case REQUIREMENT_NO_NEW_PRIVS: 
                has_no_new_privs = 1; 
                break;
            case REQUIREMENT_SECCOMP:      
                has_seccomp = 1;      
                break;
            case REQUIREMENT_LANDLOCK:     
                has_landlock = 1;     
                break;
            case REQUIREMENT_SELINUX:
                has_selinux = 1;
                break;
            default: 
                break;
        }
    }

    // seccomp and Landlock require no_new_privs
    if ((has_seccomp || has_landlock) && !has_no_new_privs) {
        fprintf(stderr, "Prerequisite missing: seccomp or landlock require no_new_privs in mandatory requirements\n");
        return POLICY_ERR_VALIDATION;
    }

    // Landlock requires at least one handled operation
    if (has_landlock && p->filesystem.handled_operations_count == 0) {
        fprintf(stderr, "Prerequisite missing: landlock requires at least one handled_operations entry\n");
        return POLICY_ERR_VALIDATION;
    }

    if (has_selinux && p->mac_context.status != MAC_ACTIVE) {
        fprintf(stderr, "Prerequisite missing: mandatory SELinux requires mac_context.status=active\n");
        return POLICY_ERR_VALIDATION;
    }
    
    return POLICY_OK;
}
