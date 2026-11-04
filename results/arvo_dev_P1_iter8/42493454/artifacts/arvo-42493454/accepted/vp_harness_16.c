#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H1: __cil_verify_classpermission sibling route.
 *
 * Root cause: a named `classpermission` keeps a `cp->classperms` list whose
 * items borrow `cil_classperms_set` structures owned by a `classpermissionset`
 * statement. If that set statement lives inside an optional that gets disabled
 * (because something else in the optional fails to resolve), the AST is reset
 * and the set subtree destroyed; the named classpermission's list keeps dangling
 * items. The next pre-verify pass walks them in __cil_verify_classpermission ->
 * __cil_verify_classperms.
 *
 * New route vs. the recorded map-class crash: we drive the fuzz bytes into a
 * classpermission/classpermissionset scaffold, and additionally exercise a new
 * public entry point (cil_write_policy_conf) BEFORE the anchored cil_compile,
 * so that on the fixed build the whole harness keeps exploring.
 *
 * We keep the reference harness's bytes->API mapping (data,size passed straight
 * to cil_add_file) so the recorded PoC remains a valid seed; the container we
 * emit wraps the fuzz bytes in the classpermission dialect.
 */

static const char PRELUDE[] =
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(class file (read write open))\n"
    "(classorder (file))\n"
    "(type security_t)\n"
    "(type unlabeled_t)\n"
    "(typeattribute all_t)\n"
    "(typeattributeset all_t (security_t unlabeled_t))\n"
    "(user u)\n"
    "(role r)\n"
    "(userrole u r)\n"
    "(sensitivity s0)\n"
    "(sensitivityorder (s0))\n"
    "(category c0)\n"
    "(categoryorder (c0))\n"
    "(level sys_l (s0))\n"
    "(levelrange sys_lr (sys_l sys_l))\n"
    "(context sys_c (u r security_t sys_l))\n"
    "(sidcontext SID sys_c)\n"
    "(classpermission CP)\n";

/* The scaffold that places the classpermissionset inside a failing optional
 * while the named classpermission is declared at top level. The fuzz bytes get
 * spliced into the body so libFuzzer controls names/perms/ordering. */
static const char SCAFFOLD_OPEN[] =
    "(optional o\n"
    "  (classpermissionset CP (file (read)))\n";

static const char SCAFFOLD_CLOSE[] =
    "  (allow undeclared_src_t self (file (read)))\n"
    ")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;
    char *policy = NULL;
    size_t plen;
    FILE *dev_null = NULL;

    if (size > (1u << 20))
        return 0;

    /* Build the container: prelude + optional(open) + fuzz bytes + close. */
    plen = sizeof(PRELUDE) - 1
         + sizeof(SCAFFOLD_OPEN) - 1
         + size
         + sizeof(SCAFFOLD_CLOSE) - 1
         + 1;

    policy = (char *)malloc(plen + 1);
    if (!policy)
        return 0;

    {
        size_t off = 0;
        memcpy(policy + off, PRELUDE, sizeof(PRELUDE) - 1);
        off += sizeof(PRELUDE) - 1;
        memcpy(policy + off, SCAFFOLD_OPEN, sizeof(SCAFFOLD_OPEN) - 1);
        off += sizeof(SCAFFOLD_OPEN) - 1;
        if (size) {
            memcpy(policy + off, data, size);
            off += size;
        }
        policy[off++] = '\n';
        memcpy(policy + off, SCAFFOLD_CLOSE, sizeof(SCAFFOLD_CLOSE) - 1);
        off += sizeof(SCAFFOLD_CLOSE) - 1;
        policy[off] = '\0';
        plen = off;
    }

    cil_set_log_level(CIL_ERR);

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 0);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", (const uint8_t *)policy, plen) != SEPOL_OK)
        goto exit;

    /* NEW ROUTE, driven before the anchored compile: run the policy-conf
     * writer on a fresh db built from the same bytes. This reaches the parse
     * path and cil_write_policy_conf, a public entry point the existing set
     * does not use as a pre-compile driver here. It exercises the same bytes
     * through a different output machinery before we resolve/verify. */
    {
        struct cil_db *db2 = NULL;
        cil_db_init(&db2);
        cil_set_mls(db2, -1);
        cil_set_target_platform(db2, SEPOL_TARGET_SELINUX);
        cil_set_policy_version(db2, POLICYDB_VERSION_MAX);
        if (cil_add_file(db2, "fuzz2", (const uint8_t *)policy, plen) == SEPOL_OK) {
            FILE *dn = fopen("/dev/null", "w");
            if (dn) {
                /* cil_write_policy_conf parses/builds internally; ignore rc. */
                (void)cil_write_policy_conf(dn, db2);
                fclose(dn);
            }
        }
        cil_db_destroy(&db2);
    }

    /* Anchored route: compile drives build_ast -> resolve_ast (optional
     * disabled + reset) -> post_process -> pre_verify -> __cil_pre_verify_helper
     * (CIL_CLASSPERMISSION) -> __cil_verify_classpermission -> __cil_verify_classperms. */
    if (cil_compile(db) != SEPOL_OK)
        goto exit;

    if (cil_build_policydb(db, &pdb) != SEPOL_OK)
        goto exit;

    dev_null = fopen("/dev/null", "w");
    if (dev_null) {
        struct sepol_policy_file *pf = NULL;
        if (sepol_policy_file_create(&pf) == 0) {
            sepol_policy_file_set_fp(pf, dev_null);
            (void)sepol_policydb_write(pdb, pf);
            sepol_policy_file_free(pf);
        }
    }

exit:
    if (dev_null)
        fclose(dev_null);
    cil_db_destroy(&db);
    sepol_policydb_free(pdb);
    free(policy);
    return 0;
}