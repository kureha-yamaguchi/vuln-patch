#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4: cil_resolve_classperms -> classmapping whose classperms reference
 * another map class (map->map chain) across an optional.
 *
 * Anchor: feed the fuzzed bytes to cil_add_file/cil_compile exactly as the
 * reference harness does, so the recorded PoC remains a valid seed.
 *
 * New route: prepend a fixed CIL scaffold that builds the map->map chain
 * (two classmaps CM1/CM2, a top-level classmapping CM2->CM1, and an optional
 * classmapping CM1->file that fails because it references an undeclared type),
 * forcing the resolve/reset/re-resolve passes to run over shared classperms.
 * Then drive a different public entry point (cil_write_policy_conf) over the
 * compiled DB before the known crash would otherwise end execution on the
 * fixed build.
 */

static const char g_scaffold[] =
    "(class file (read write))\n"
    "(classorder (file))\n"
    "(classmap CM1 (p1 p2))\n"
    "(classmap CM2 (q1 q2))\n"
    "(classmapping CM2 q1 (CM1 (p1)))\n"
    "(optional o1\n"
    "  (classmapping CM1 p1 (file (read)))\n"
    "  (typeattributeset nonexistent_attr (nonexistent_type))\n"
    ")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;
    char *conf = NULL;
    size_t conf_len = 0;

    /* Build a combined buffer: fixed scaffold + fuzzed payload.
     * The fuzzed bytes are spliced in verbatim (no re-encoding), so the
     * recorded PoC stays a valid, meaningful seed and mutations drive new
     * states through the map->map classmapping resolve path. */
    size_t total = sizeof(g_scaffold) - 1 + size;
    char *buf = (char *)malloc(total + 1);
    if (buf == NULL)
        return 0;
    memcpy(buf, g_scaffold, sizeof(g_scaffold) - 1);
    if (size > 0)
        memcpy(buf + (sizeof(g_scaffold) - 1), data, size);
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

    if (cil_add_file(db, "fuzz", buf, total) != SEPOL_OK)
        goto exit;

    /* Anchor: drives build_ast -> resolve_ast (optional disable + reset +
     * re-resolve) -> pre_verify -> __cil_verify_map_class ->
     * __cil_verify_classperms over the possibly-dangling shared classperms. */
    if (cil_compile(db) != SEPOL_OK)
        goto exit;

    /* New route (fixed build only): exercise the policy-conf emitter over the
     * compiled DB. This walks the same resolved AST / classmapping state
     * through a different public entry point than the accepted set's
     * build_policydb path. 2-arg signature. */
    if (cil_write_policy_conf(db, &conf) == SEPOL_OK) {
        /* nothing to assert; just drive the walk */
    }
    if (conf != NULL) {
        free(conf);
        conf = NULL;
    }

    if (cil_build_policydb(db, &pdb) != SEPOL_OK)
        goto exit;

exit:
    if (conf != NULL)
        free(conf);
    cil_db_destroy(&db);
    sepol_policydb_free(pdb);
    free(buf);
    return 0;
}