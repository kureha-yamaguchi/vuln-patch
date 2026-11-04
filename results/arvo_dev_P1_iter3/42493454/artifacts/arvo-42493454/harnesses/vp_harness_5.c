#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H1 harness: __cil_verify_classperms via the SET branch.
 *
 * Route differs from the recorded (map-class) PoC: we shape a
 * (classpermission ...) / (classpermissionset ...) scaffold so that
 * cil_pre_verify -> __cil_pre_verify_helper hits CIL_CLASSPERMISSION ->
 * __cil_verify_classpermission -> __cil_verify_classperms, exercising
 * the SET branch (cp_set->set->classperms) under the same lifetime
 * assumption that the original UAF violated.
 *
 * It also opens a NEW route by feeding the same fuzzed bytes into the DB
 * through TWO cil_add_file() calls (re-entrant / merged parse) when a
 * carved control byte selects it, so overlapping/duplicate classpermission
 * and classmapping declarations across files can trigger the destroy of a
 * classperms_set list that a live classpermission perm still points at.
 */

/* A classpermissionset scaffold that references a classpermission which the
 * fuzzed payload may also declare, creating overlapping/duplicate decls so
 * cil_destroy_classperms_list frees a set still referenced during verify. */
static const char g_scaffold[] =
    "(class CLS (p0 p1))\n"
    "(classorder (CLS))\n"
    "(classpermission cp0)\n"
    "(classpermissionset cp0 (CLS (p0 p1)))\n"
    "(classpermission cp1)\n"
    "(classpermissionset cp1 (CLS (p0)))\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* Carve one control byte to vary the route; give the fuzzer the full
     * range rather than clamping to a "safe" value. */
    uint8_t mode = data[0];

    /* The remainder is the real CIL payload, passed verbatim to the API the
     * same way the reference harness passes (data, size) -- so the recorded
     * PoC remains a valid seed. */
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    struct cil_db *db = NULL;

    cil_set_log_level(CIL_ERR);

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    /* Enable multiple declarations so overlapping classpermission /
     * classmapping statements across files are accepted and later merged,
     * which is what drives the destroy of a classperms_set list. */
    cil_set_multiple_decls(db, (mode & 0x01) ? 1 : 0);
    cil_set_disable_neverallow(db, 1);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, (mode & 0x02) ? 1 : 0);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    /* First input: a classpermission/classpermissionset scaffold that steers
     * __cil_pre_verify_helper down the CIL_CLASSPERMISSION ->
     * __cil_verify_classpermission -> __cil_verify_classperms SET branch. */
    if (cil_add_file(db, "scaffold",
                     (const char *)g_scaffold,
                     sizeof(g_scaffold) - 1) != SEPOL_OK)
        goto exit;

    /* Second input: the fuzzed payload (the PoC seed lands here, verbatim).
     * Merged into the same DB, so its classmapping / classpermission decls
     * can overlap the scaffold's cp0/cp1 and CLS, producing the duplicate
     * declarations whose destruction frees a still-referenced set. */
    if (cil_add_file(db, "fuzz",
                     (const char *)payload, payload_len) != SEPOL_OK)
        goto exit;

    /* Optionally add the payload a second time to exercise the re-entrant /
     * duplicate-declaration merge path even harder. */
    if (mode & 0x04) {
        if (cil_add_file(db, "fuzz2",
                         (const char *)payload, payload_len) != SEPOL_OK)
            goto exit;
    }

    /* Drives cil_build_ast -> cil_resolve_ast -> cil_post_process ->
     * cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper, reaching
     * __cil_verify_classperms along the classpermission (SET) path. */
    if (cil_compile(db) != SEPOL_OK)
        goto exit;

exit:
    cil_db_destroy(&db);
    return 0;
}