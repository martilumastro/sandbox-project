#define _GNU_SOURCE

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <yaml.h>
#include "policy.h"

enum Context {
    CTX_ROOT, //level 0: first-level keys 
    CTX_NAMESPACES, // inside namespaces 
    CTX_FILESYSTEM, // inside filesystem
    CTX_FILESYSTEM_LIST, // inside a sequence of filesystem operations (write/read/deny)
    CTX_SYSCALLS, // inside syscalls
    CTX_SYSCALL_LIST, // inside syscall allow/deny
    CTX_CAPABILITIES, // inside capabilities
    CTX_MAC_CONTEXT, // inside mac_context
    CTX_REQUIREMENTS, // inside requirements
    CTX_REQUIREMENTS_LIST, // inside mandatory/order
    CTX_BPF_LSM, // inside bpf_lsm
};


static int parse_fs_operation(const char *s) {
    if (strcmp(s, "write_file") == 0) return FS_WRITE_FILE;
    if (strcmp(s, "remove_file") == 0) return FS_REMOVE_FILE;
    if (strcmp(s, "remove_dir") == 0) return FS_REMOVE_DIR;
    if (strcmp(s, "make_dir") == 0) return FS_MAKE_DIR;
    if (strcmp(s, "make_reg") == 0) return FS_MAKE_REG;
    return -1;
}

static int parse_syscall_profile(const char *s) {
    if (strcmp(s, "minimal") == 0) return SYSCALL_PROFILE_MINIMAL;
    if (strcmp(s, "default") == 0) return SYSCALL_PROFILE_DEFAULT;
    if (strcmp(s, "strict") == 0) return SYSCALL_PROFILE_STRICT;
    if (strcmp(s, "custom") == 0) return SYSCALL_PROFILE_CUSTOM;
    return -1;
}

static int parse_cap_drop(const char *s) {
    if (strcmp(s, "ALL") == 0) return CAP_DROP_ALL;
    if (strcmp(s, "DROP") == 0) return CAP_DROP;
    if (strcmp(s, "ALLOW") == 0) return CAP_ALLOW;
    if (strcmp(s, "SET") == 0) return CAP_SET;
    if (strcmp(s, "CLEAR") == 0) return CAP_CLEAR;
    if (strcmp(s, "SET_BOUNDING") == 0) return CAP_SET_BOUNDING;
    return -1;
}

static int parse_mac_status(const char *s) {
    if (strcmp(s, "pending") == 0) return MAC_PENDING;
    if (strcmp(s, "active") == 0) return MAC_ACTIVE;
    if (strcmp(s, "inactive") == 0) return MAC_INACTIVE;
    if (strcmp(s, "error") == 0) return MAC_ERROR;
    if (strcmp(s, "not_supported") == 0) return MAC_NOT_SUPPORTED;
    return -1;
}

static int parse_requirement(const char *s) {
    if (strcmp(s, "no_new_privs") == 0) return REQUIREMENT_NO_NEW_PRIVS;
    if (strcmp(s, "namespaces") == 0) return REQUIREMENT_NAMESPACE;
    if (strcmp(s, "seccomp") == 0) return REQUIREMENT_SECCOMP;
    if (strcmp(s, "landlock") == 0) return REQUIREMENT_LANDLOCK;
    if (strcmp(s, "capabilities") == 0) return REQUIREMENT_CAPABILITIES;
    if (strcmp(s, "selinux") == 0) return REQUIREMENT_SELINUX;
    return -1;
}

static int parse_order(const char *s) {
    if (strcmp(s, "no_new_privs") == 0) return ORDER_NO_NEW_PRIVS;
    if (strcmp(s, "landlock") == 0) return ORDER_LANDLOCK;
    if (strcmp(s, "seccomp") == 0) return ORDER_SECCOMP;
    if (strcmp(s, "namespaces") == 0) return ORDER_NAMESPACE;
    if (strcmp(s, "capabilities") == 0) return ORDER_CAPABILITIES;
    if (strcmp(s, "selinux") == 0) return ORDER_SELINUX;
    return -1;
}

static int parse_bpf_status(const char *s) {
    if (strcmp(s, "pending") == 0) return BPF_PENDING;
    if (strcmp(s, "active") == 0) return BPF_ACTIVE;
    if (strcmp(s, "inactive") == 0) return BPF_INACTIVE;
    if (strcmp(s, "error") == 0) return BPF_ERROR;
    if (strcmp(s, "not_supported") == 0) return BPF_NOT_SUPPORTED;
    return -1;
}

static int parse_bpf_rule(const char *s) {
    if (strcmp(s, "none") == 0) return BPF_RULE_NONE;
    if (strcmp(s, "allow") == 0) return BPF_RULE_ALLOW;
    if (strcmp(s, "deny") == 0) return BPF_RULE_DENY;
    if (strcmp(s, "log") == 0) return BPF_RULE_LOG;
    if (strcmp(s, "kill") == 0) return BPF_RULE_KILL;
    return -1;
}

static int parse_bool(const char *s) {
    if (strcmp(s, "true") == 0)  
        return 1;
    if (strcmp(s, "false") == 0)
        return 0;
    return -1;
}

static int append_string(char ***arr, size_t *count, const char *value) {
    if (*count >= SIZE_MAX / sizeof(**arr))
        return -1;
    char **new_arr = realloc(*arr, (*count + 1) * sizeof(char *));
    if (new_arr == NULL) 
        return -1;
    *arr = new_arr;
    new_arr[*count] = NULL;
    new_arr[*count] = strdup(value);
    if (new_arr[*count] == NULL) 
        return -1;
    (*count)++;
    return 0;
}

static int append_fs_operation(FsOperation **arr, size_t *count, FsOperation op) {
    if (*count >= SIZE_MAX / sizeof(**arr))
        return -1;
    FsOperation *new_arr = realloc(*arr, (*count + 1) * sizeof(FsOperation));
    if (new_arr == NULL) 
        return -1;
    new_arr[*count] = op;
    *arr = new_arr;
    (*count)++;
    return 0;
}

static int append_requirement(RequirementsMandatory **arr, size_t *count, RequirementsMandatory r) {
    if (*count >= SIZE_MAX / sizeof(**arr))
        return -1;
    RequirementsMandatory *new_arr = realloc(*arr, (*count + 1) * sizeof(RequirementsMandatory));
    if (new_arr == NULL) 
        return -1;
    new_arr[*count] = r;
    *arr = new_arr;
    (*count)++;
    return 0;
}

static int append_order(RequirementsOrder **arr, size_t *count, RequirementsOrder o) {
    if (*count >= SIZE_MAX / sizeof(**arr))
        return -1;
    RequirementsOrder *new_arr = realloc(*arr, (*count + 1) * sizeof(RequirementsOrder));
    if (new_arr == NULL) 
        return -1;
    new_arr[*count] = o;
    *arr = new_arr;
    (*count)++;
    return 0;
}

/* Replace an owned string only after its new value has been allocated. */
static int replace_string(char **destination, const char *value)
{
    char *copy = strdup(value);
    if (copy == NULL)
        return -1;

    free(*destination);
    *destination = copy;
    return 0;
}


/* Read the YAML policy into typed fields and reject malformed input. */
int parse_policy(const char *path, struct Policy *out) {
    if (out == NULL) {
        fprintf(stderr, "parse_policy: out is NULL\n");
        return POLICY_ERR_PARSE;
    }
    *out = (struct Policy){0};

    FILE *file = fopen(path, "r");
    if (file == NULL) {
        perror("fopen");
        return POLICY_ERR_PARSE;
    }

    yaml_parser_t parser;
    if (!yaml_parser_initialize(&parser)) {
        fprintf(stderr, "Failed to initialize YAML parser\n");
        fclose(file);
        return POLICY_ERR_PARSE;
    }
    yaml_parser_set_input_file(&parser, file);

    yaml_event_t event;
    int stream_end = 0;
    int result = POLICY_OK;

    enum Context context = CTX_ROOT;
    enum Context return_context = CTX_ROOT;
    char *current_key = NULL;
    char *current_list = NULL;
    int expecting_key = 1;

    while (!stream_end) {
        if (!yaml_parser_parse(&parser, &event)) {
            fprintf(stderr, "YAML parsing error: %s\n", parser.problem ? parser.problem : "Unknown error");
            result = POLICY_ERR_PARSE;
            break;
        }

        switch (event.type) {

            case YAML_STREAM_END_EVENT:
                stream_end = 1;
                break;

            case YAML_MAPPING_START_EVENT:
                if (context == CTX_ROOT && current_key != NULL) {
                    if (strcmp(current_key, "namespaces") == 0) {
                        context = CTX_NAMESPACES;
                    } else if (strcmp(current_key, "filesystem") == 0) {
                        context = CTX_FILESYSTEM;
                    } else if (strcmp(current_key, "syscalls") == 0) {
                        context = CTX_SYSCALLS;
                    } else if (strcmp(current_key, "capabilities") == 0) {
                        context = CTX_CAPABILITIES;
                    } else if (strcmp(current_key, "mac_context") == 0) {
                        context = CTX_MAC_CONTEXT;
                    } else if (strcmp(current_key, "requirements") == 0) {
                        context = CTX_REQUIREMENTS;
                    } else if (strcmp(current_key, "bpf_lsm") == 0) {
                        context = CTX_BPF_LSM;
                    } else {
                        fprintf(stderr, "Unexpected mapping for policy field: %s\n", current_key);
                        result = POLICY_ERR_PARSE;
                        yaml_event_delete(&event);
                        goto cleanup;
                    }
                    free(current_key);
                    current_key = NULL;
                } else if (context != CTX_ROOT) {
                    fprintf(stderr, "Unexpected nested mapping in policy\n");
                    result = POLICY_ERR_PARSE;
                    yaml_event_delete(&event);
                    goto cleanup;
                }
                expecting_key = 1;
                break;

            case YAML_MAPPING_END_EVENT:
                if (context == CTX_NAMESPACES || context == CTX_FILESYSTEM || context == CTX_SYSCALLS || context == CTX_CAPABILITIES || context == CTX_MAC_CONTEXT || context == CTX_REQUIREMENTS || context == CTX_BPF_LSM) {
                    context = CTX_ROOT;
                }
                expecting_key = 1;
                break;

            case YAML_SEQUENCE_START_EVENT:
                /* 
                    The current key is a list: 
                    we enter the *_LIST context and store the context to return to. 
                */
                if (context == CTX_FILESYSTEM && current_key != NULL && (strcmp(current_key, "handled_operations") == 0 || strcmp(current_key, "write") == 0 || strcmp(current_key, "read") == 0 || strcmp(current_key, "deny") == 0)) {
                    free(current_list);
                    current_list = current_key;
                    current_key = NULL;
                    return_context = CTX_FILESYSTEM;
                    context = CTX_FILESYSTEM_LIST;
                } else if (context == CTX_SYSCALLS && current_key != NULL && (strcmp(current_key, "allow") == 0 || strcmp(current_key, "deny") == 0)) {
                    free(current_list);
                    current_list = current_key;
                    current_key = NULL;
                    return_context = CTX_SYSCALLS;
                    context = CTX_SYSCALL_LIST;
                } else if (context == CTX_REQUIREMENTS && current_key != NULL && (strcmp(current_key, "mandatory") == 0 || strcmp(current_key, "order") == 0)) {
                    free(current_list);
                    current_list = current_key;
                    current_key = NULL;
                    return_context = CTX_REQUIREMENTS;
                    context = CTX_REQUIREMENTS_LIST;
                } else {
                    fprintf(stderr, "Unexpected sequence in policy\n");
                    result = POLICY_ERR_PARSE;
                    yaml_event_delete(&event);
                    goto cleanup;
                }
                expecting_key = 0;
                break;

            case YAML_SEQUENCE_END_EVENT:
                context = return_context;
                free(current_list);
                current_list = NULL;
                expecting_key = 1;
                break;

            case YAML_SCALAR_EVENT: {
                char *value = (char *)event.data.scalar.value;

                if (expecting_key) {
                    free(current_key);
                    current_key = strdup(value);
                    if (current_key == NULL) {
                        fprintf(stderr, "Out of memory while parsing policy key\n");
                        result = POLICY_ERR_PARSE;
                        yaml_event_delete(&event);
                        goto cleanup;
                    }
                    expecting_key = 0;
                    break;
                }

                int rc = 0;

                if (context == CTX_ROOT) {
                    if (strcmp(current_key, "version") == 0) {
                        if (replace_string(&out->version, value) < 0) rc = -1;
                    } else if (strcmp(current_key, "description") == 0) {
                        if (replace_string(&out->description, value) < 0) rc = -1;
                    } else if (strcmp(current_key, "category") == 0) {
                        if (replace_string(&out->category, value) < 0) rc = -1;
                    } else {
                        fprintf(stderr, "Unknown policy field: %s\n", current_key);
                        rc = -1;
                    }
                } else if (context == CTX_NAMESPACES) {
                    if (strcmp(current_key, "mnt") != 0 && strcmp(current_key, "pid") != 0 &&
                        strcmp(current_key, "net") != 0 && strcmp(current_key, "ipc") != 0 &&
                        strcmp(current_key, "uts") != 0 && strcmp(current_key, "user") != 0 &&
                        strcmp(current_key, "cgroup") != 0 && strcmp(current_key, "time") != 0) {
                        fprintf(stderr, "Unknown namespaces field: %s\n", current_key);
                        rc = -1;
                    }
                    int b = parse_bool(value);
                    if (rc == 0 && b < 0) {
                        fprintf(stderr, "Invalid bool for namespaces.%s\n", current_key); 
                        rc = -1; 
                    }
                    else if (rc == 0 && strcmp(current_key, "mnt") == 0) out->namespaces.mnt = b;
                    else if (rc == 0 && strcmp(current_key, "pid") == 0) out->namespaces.pid = b;
                    else if (rc == 0 && strcmp(current_key, "net") == 0) out->namespaces.net = b;
                    else if (rc == 0 && strcmp(current_key, "ipc") == 0) out->namespaces.ipc = b;
                    else if (rc == 0 && strcmp(current_key, "uts") == 0) out->namespaces.uts = b;
                    else if (rc == 0 && strcmp(current_key, "user") == 0) out->namespaces.user = b;
                    else if (rc == 0 && strcmp(current_key, "cgroup") == 0) out->namespaces.cgroup = b;
                    else if (rc == 0 && strcmp(current_key, "time") == 0) out->namespaces.time = b;
                } else if (context == CTX_FILESYSTEM) {
                    fprintf(stderr, "Unexpected scalar in filesystem section: %s\n", current_key);
                    rc = -1;
                } else if (context == CTX_FILESYSTEM_LIST) {
                    if (strcmp(current_list, "handled_operations") == 0) {
                        int op = parse_fs_operation(value);
                        if (op < 0) { 
                            fprintf(stderr, "Invalid op: %s\n", value); 
                            rc = -1; 
                        }
                        else if (append_fs_operation(&out->filesystem.handled_operations, &out->filesystem.handled_operations_count, (FsOperation)op) < 0) rc = -1;
                    
                    } else if (strcmp(current_list, "write") == 0) {
                        if (append_string(&out->filesystem.write, &out->filesystem.write_count, value) < 0) rc = -1;
                    
                    } else if (strcmp(current_list, "read") == 0) {
                        if (append_string(&out->filesystem.read, &out->filesystem.read_count, value) < 0) rc = -1;
                    
                    } else if (strcmp(current_list, "deny") == 0) {
                        if (append_string(&out->filesystem.deny, &out->filesystem.deny_count, value) < 0) rc = -1;
                    } else {
                        fprintf(stderr, "Unknown filesystem list: %s\n", current_list ? current_list : "(null)");
                        rc = -1;
                    }
                } else if (context == CTX_SYSCALLS) {
                    if (strcmp(current_key, "profile") == 0) {
                        int p = parse_syscall_profile(value);
                        if (p < 0) { 
                            fprintf(stderr, "Invalid profile: %s\n", value); 
                            rc = -1; 
                        }
                        else out->syscalls.profile = (SyscallProfile)p;
                    } else {
                        fprintf(stderr, "Unknown syscalls field: %s\n", current_key);
                        rc = -1;
                    }
                } else if (context == CTX_SYSCALL_LIST) {
                    if (strcmp(current_list, "allow") == 0) {
                        if (append_string(&out->syscalls.allow, &out->syscalls.allow_count, value) < 0) rc = -1;
                    } else if (strcmp(current_list, "deny") == 0) {
                        if (append_string(&out->syscalls.deny, &out->syscalls.deny_count, value) < 0) rc = -1;
                    } else {
                        fprintf(stderr, "Unknown syscalls list: %s\n", current_list ? current_list : "(null)");
                        rc = -1;
                    }
                } else if (context == CTX_CAPABILITIES) {
                    if (strcmp(current_key, "drop") == 0) {
                        int d = parse_cap_drop(value);
                        if (d < 0) { 
                            fprintf(stderr, "Invalid drop: %s\n", value); 
                            rc = -1; 
                        }
                        else out->capabilities.drop = (CapabilitiesDrop)d;
                    } else {
                        fprintf(stderr, "Unknown capabilities field: %s\n", current_key);
                        rc = -1;
                    }
                } else if (context == CTX_MAC_CONTEXT) {
                    if (strcmp(current_key, "selinux_domain") == 0) {
                        if (replace_string(&out->mac_context.selinux_domain, value) < 0) rc = -1;
                    } else if (strcmp(current_key, "status") == 0) {
                        int s = parse_mac_status(value);
                        if (s < 0) { 
                            fprintf(stderr, "Invalid MAC status: %s\n", value); 
                            rc = -1; 
                        }
                        else out->mac_context.status = (MacStatus)s;
                    } else {
                        fprintf(stderr, "Unknown mac_context field: %s\n", current_key);
                        rc = -1;
                    }
                } else if (context == CTX_REQUIREMENTS) {
                    if (strcmp(current_key, "fail_closed") == 0) {
                        int b = parse_bool(value);
                        if (b < 0) { 
                            fprintf(stderr, "Invalid fail_closed\n"); 
                            rc = -1; 
                        }
                        else out->requirements.fail_closed = b;
                    } else {
                        fprintf(stderr, "Unknown requirements field: %s\n", current_key);
                        rc = -1;
                    }
                } else if (context == CTX_REQUIREMENTS_LIST) {
                    if (strcmp(current_list, "mandatory") == 0) {
                        int r = parse_requirement(value);
                        if (r < 0) { 
                            fprintf(stderr, "Invalid requirement: %s\n", value); 
                            rc = -1; 
                        }
                        else if (append_requirement(&out->requirements.mandatory, &out->requirements.mandatory_count, (RequirementsMandatory)r) < 0) rc = -1;
                    } else if (strcmp(current_list, "order") == 0) {
                        int o = parse_order(value);
                        if (o < 0) { 
                            fprintf(stderr, "Invalid order: %s\n", value); 
                            rc = -1; 
                        }
                        else if (append_order(&out->requirements.order, &out->requirements.order_count, (RequirementsOrder)o) < 0) rc = -1;
                    } else {
                        fprintf(stderr, "Unknown requirements list: %s\n", current_list ? current_list : "(null)");
                        rc = -1;
                    }
                } else if (context == CTX_BPF_LSM) {
                    if (strcmp(current_key, "status") == 0) {
                        int s = parse_bpf_status(value);
                        if (s < 0) { 
                            fprintf(stderr, "Invalid BPF status: %s\n", value); 
                            rc = -1; 
                        }
                        else out->bpf_lsm.status = (BpfStatus)s;
                    } else if (strcmp(current_key, "rule") == 0) {
                        int r = parse_bpf_rule(value);
                        if (r < 0) { 
                            fprintf(stderr, "Invalid BPF rule: %s\n", value); 
                            rc = -1; 
                        }
                        else out->bpf_lsm.rule = (BpfRule)r;
                    } else {
                        fprintf(stderr, "Unknown bpf_lsm field: %s\n", current_key);
                        rc = -1;
                    }
                }

                if (rc < 0) {
                    result = POLICY_ERR_PARSE;
                    yaml_event_delete(&event);
                    goto cleanup;
                }

                free(current_key);
                current_key = NULL;
                /* 
                    If we are in a sequence (*_LIST), the next scalar is still a value, not a key. 
                    Only outside of sequences do we revert to "expecting_key = 1". */
                if (context == CTX_FILESYSTEM_LIST || context == CTX_SYSCALL_LIST || context == CTX_REQUIREMENTS_LIST) {
                    expecting_key = 0;
                } else {
                    expecting_key = 1;
                }
                break;
            }

            default:
                break;
        }

        yaml_event_delete(&event);
    }

cleanup:
    free(current_key);
    free(current_list);
    yaml_parser_delete(&parser);
    if (fclose(file) != 0) {
        perror("fclose");
        result = POLICY_ERR_PARSE;
    }
    if (result != POLICY_OK)
        free_policy(out);
    return result;
}
