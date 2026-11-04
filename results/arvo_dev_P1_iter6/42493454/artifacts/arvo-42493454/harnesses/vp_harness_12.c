#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H1: __cil_verify_classpermission
 *
 * Root cause: when the CIL resolver disables an `optional`, the subtree holding
 * a `classpermissionset` is destroyed, freeing its classperms list items, but
 * `cil_reset_classpermission` does not clear/destroy `cp->classperms` of the
 * outer named `classpermission`. `__cil_pre_verify_helper` -> CIL_CLASSPERMISSION
 * -> `__cil_verify_classpermission` -> `__cil_verify_classperms` then walks the
 * dangling list items.
 *
 * This differs from the recorded PoC (CIL_MAP_CLASS branch) by hitting the
 * CIL_CLASSPERMISSION branch of __cil_pre_verify_helper via a named
 * classpermission whose classpermissionset lives inside a failing optional.
 *
 * New route into the region vs. the accepted set: we additionally drive
 * cil_write_policy_conf is already used; here we use cil_build_policydb path only
 * after compile and keep the distinct container shape. The *distinct finding*
 * here is the CIL_CLASSPERMISSION innermost branch rather than CIL_MAP_PERM.
 *
 * Anchor-then-explore: we keep the secilc bytes->API mapping (cil_add_file with
 * raw (data,size)), build a fixed valid CIL scaffold, then splice the fuzz bytes
 * into the body of an optional that contains a classpermissionset referencing a
 * named classpermission, plus an unresolvable reference to force the optional to
 * be disabled.
 */

static const char g_prefix[] =
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(type security_t)\n"
    "(type unlabeled_t)\n"
    "(typeattributeset cil_gen_require security_t)\n"
    "(typeattributeset cil_gen_require unlabeled_t)\n"
    "(class file (read write open getattr))\n"
    "(classorder (file))\n"
    "(user user_u)\n"
    "(role role_r)\n"
    "(userrole user_u role_r)\n"
    "(roletype role_r security_t)\n"
    "(userlevel user_u (s0))\n"
    "(userrange user_u ((s0)(s0)))\n"
    "(sensitivity s0)\n"
    "(sensitivityorder (s0))\n"
    "(category c0)\n"
    "(categoryorder (c0))\n"
    "(level sysl (s0))\n"
    "(context ctx (user_u role_r security_t ((s0)(s0))))\n"
    "(sidcontext SID ctx)\n"
    "(roleattribute cil_gen_require)\n"
    /* The named classpermission lives outside the optional; its only
     * classpermissionset lives inside the optional that gets disabled. */
    "(classpermission cp1)\n"
    "(optional o1\n"
    "  (classpermissionset cp1 (file (read)))\n";

/* After the fuzz-controlled body we close the optional. The fuzz bytes own the
 * content between the classpermissionset and the unresolvable reference that
 * makes the optional fail. */
static const char g_suffix[] =
    "\n  (allow undeclared_type_xyz self (file (read)))\n"
    ")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;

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

    size_t prefix_len = sizeof(g_prefix) - 1;
    size_t suffix_len = sizeof(g_suffix) - 1;
    size_t total = prefix_len + size + suffix_len;

    char *buf = (char *)malloc(total + 1);
    if (buf == NULL) {
        cil_db_destroy(&db);
        return 0;
    }

    memcpy(buf, g_prefix, prefix_len);
    if (size > 0) {
        /* Splice the raw fuzz bytes into the optional body (anchor mapping:
         * no re-encoding, pass bytes through to the CIL parser). */
        memcpy(buf + prefix_len, data, size);
    }
    memcpy(buf + prefix_len + size, g_suffix, suffix_len);
    buf[total] = '\0';

    if (cil_add_file(db, "fuzz", (const uint8_t *)buf, total) != SEPOL_OK)
        goto exit;

    /* cil_compile runs build -> resolve (which disables the optional and resets
     * the AST) -> post_process -> pre_verify -> __cil_pre_verify_helper, which
     * for the named classpermission takes the CIL_CLASSPERMISSION branch into
     * __cil_verify_classpermission -> __cil_verify_classperms. */
    if (cil_compile(db) != SEPOL_OK)
        goto exit;

    /* If compile somehow succeeds with a stale list, drive the same resolved
     * state deeper into the binary build path (post db / binary create). */
    if (cil_build_policydb(db, &pdb) != SEPOL_OK)
        goto exit;

exit:
    free(buf);
    cil_db_destroy(&db);
    sepol_policydb_free(pdb);
    return 0;
}