#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H7: __cil_verify_classperms reached via the SET branch recursion
 *     (map perm -> named classpermission -> map perm) across two optionals.
 *
 * Route-in divergence from the reference harness:
 *   - We build an in-harness CIL scaffold that forces the classmap / named
 *     classpermission / classmapping chain with an optional containing a
 *     classpermissionset plus a deliberately unresolvable reference, so the
 *     optional is disabled and the AST reset+re-resolved. The map perm's
 *     borrowed classperms then dangle, and pre-verify follows them through
 *     the SET recursion branch of __cil_verify_classperms.
 *   - We also call cil_write_policy_conf() on the DB after compile succeeds
 *     (a public entry point not exercised by the anchored route before the
 *     crash), driving the same parsed state through a different output path
 *     on the fixed build.
 *
 * The fuzz bytes are spliced into the scaffold as additional raw CIL text,
 * so the recorded PoC (which is itself valid CIL) stays a valid seed and
 * the fuzzer can mutate the controlling statements freely.
 */

/* Fixed scaffold that puts us in the right dialect/branch. The fuzz bytes
 * are appended after this so mutation can grow/alter the statements that
 * control reset/disablement ordering. */
static const char g_prefix[] =
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(type T)\n"
    "(class C (p))\n"
    "(classorder (C))\n"
    "(classmap CM (p))\n"
    "(classpermission CP)\n"
    "(classmapping CM p CP)\n"
    "(classmapping CM p (C (p)))\n"
    "(optional o\n"
    "  (classpermissionset CP ((CM (p))))\n"
    "  (classpermissionset CP ((C (p))))\n"
    "  (typeattributeset UNDECLARED_ATTR (T))\n"
    ")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;

    /* Build combined input: fixed scaffold + fuzzed payload. */
    size_t plen = sizeof(g_prefix) - 1;
    size_t total = plen + size;
    char *buf = (char *)malloc(total + 1);
    if (!buf)
        return 0;
    memcpy(buf, g_prefix, plen);
    if (size)
        memcpy(buf + plen, data, size);
    buf[total] = '\0';

    cil_set_log_level(CIL_ERR);

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 1);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", (const uint8_t *)buf, total) != SEPOL_OK)
        goto exit;

    /* Anchored route: cil_compile -> cil_pre_verify -> __cil_verify_map_class
     * -> __verify_map_perm_classperms -> __cil_verify_classperms (SET branch). */
    if (cil_compile(db) != SEPOL_OK)
        goto exit;

    /* New route on the fixed build: drive the same compiled state through the
     * policy-conf writer, a public entry point the anchored path doesn't take. */
    {
        FILE *dn = fopen("/dev/null", "w");
        if (dn) {
            cil_write_policy_conf(dn, db);
            fclose(dn);
        }
    }

    if (cil_build_policydb(db, &pdb) != SEPOL_OK)
        goto exit;

exit:
    cil_db_destroy(&db);
    sepol_policydb_free(pdb);
    free(buf);
    return 0;
}