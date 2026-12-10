#ifndef POLICY_H
#define POLICY_H

#include <stdbool.h>
#include <stddef.h>

/* Return codes for parse_policy and validate_policy */
typedef enum {
    POLICY_OK,
    POLICY_ERR_PARSE,
    POLICY_ERR_VALIDATION
} PolicyResult;

/* Filesystem operations */
typedef enum {
    FS_WRITE_FILE,
    FS_REMOVE_FILE,
    FS_REMOVE_DIR,
    FS_MAKE_DIR,
    FS_MAKE_REG
} FsOperation;

/* Seccomp profiles */
typedef enum {
    SYSCALL_PROFILE_MINIMAL,
    SYSCALL_PROFILE_DEFAULT,
    SYSCALL_PROFILE_STRICT,
    SYSCALL_PROFILE_CUSTOM
} SyscallProfile;

/* Capability operations */
typedef enum {
    CAP_DROP_ALL,
    CAP_DROP,
    CAP_ALLOW,
    CAP_SET,
    CAP_CLEAR,
    CAP_SET_BOUNDING
} CapabilitiesDrop;

/* SELinux status */
typedef enum {
    MAC_PENDING,
    MAC_ACTIVE,
    MAC_INACTIVE,
    MAC_ERROR,
    MAC_NOT_SUPPORTED
} MacStatus;

/* Mandatory security requirements */
typedef enum {
    REQUIREMENT_NO_NEW_PRIVS,
    REQUIREMENT_NAMESPACE,
    REQUIREMENT_SECCOMP,
    REQUIREMENT_LANDLOCK,
    REQUIREMENT_CAPABILITIES,
    REQUIREMENT_SELINUX
} RequirementsMandatory;

/* Application order */
typedef enum {
    ORDER_NO_NEW_PRIVS,
    ORDER_LANDLOCK,
    ORDER_SECCOMP,
    ORDER_NAMESPACE,
    ORDER_CAPABILITIES,
    ORDER_SELINUX
} RequirementsOrder;

/* BPF LSM status */
typedef enum {
    BPF_PENDING,
    BPF_ACTIVE,
    BPF_INACTIVE,
    BPF_ERROR,
    BPF_NOT_SUPPORTED
} BpfStatus;

/* BPF LSM rule actions */
typedef enum {
    BPF_RULE_NONE,
    BPF_RULE_ALLOW,
    BPF_RULE_DENY,
    BPF_RULE_LOG,
    BPF_RULE_KILL
} BpfRule;

/* Namespace policy */
typedef struct {
    bool mnt;
    bool pid;
    bool net;
    bool ipc;
    bool uts;
    bool user;
    bool cgroup;
    bool time;
} NamespacePolicy;

/* Filesystem policy */
typedef struct {
    FsOperation *handled_operations;
    size_t handled_operations_count;

    char **write;
    size_t write_count;

    char **read;
    size_t read_count;

    char **deny;
    size_t deny_count;
} FilesystemPolicy;

/* Syscall policy */
typedef struct {
    SyscallProfile profile;

    char **allow;
    size_t allow_count;

    char **deny;
    size_t deny_count;
} SyscallPolicy;

/* Capability policy */
typedef struct {
    CapabilitiesDrop drop;
} CapabilityPolicy;

/* MAC context policy */
typedef struct {
    char *selinux_domain;
    MacStatus status;
} MacContextPolicy;

/* Requirements policy */
typedef struct {
    bool fail_closed;

    RequirementsMandatory *mandatory;
    size_t mandatory_count;

    RequirementsOrder *order;
    size_t order_count;
} RequirementsPolicy;

/* BPF LSM policy */
typedef struct {
    BpfStatus status;
    BpfRule rule;
} BpfLsmPolicy;

struct Policy {
    char *version;
    char *description;

    NamespacePolicy namespaces;
    FilesystemPolicy filesystem;
    SyscallPolicy syscalls;
    CapabilityPolicy capabilities;
    MacContextPolicy mac_context;
    RequirementsPolicy requirements;
    BpfLsmPolicy bpf_lsm;
    
    char *category;
};

int parse_policy(const char *path, struct Policy *out);
int validate_policy(const struct Policy *p);
void free_policy(struct Policy *p);

#endif