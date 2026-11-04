#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Fixed CIL scaffold that puts the library inside the map-class dialect so the
 * pre-verify walk reaches __cil_verify_map_class / __verify_map_perm_classperms
 * with a map class that has MULTIPLE map perms and a partial/duplicate
 * classmapping (the H3 variant). The fuzz bytes are appended as the payload so
 * the recorded PoC remains a valid seed (raw-buffer, no re-encode). */
static const char SCAFFOLD[] =
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(class base (p q r))\n"
    "(classorder (base))\n"
    "(map class mc (mp0 mp1 mp2))\n"
    /* partial/duplicate classmapping: multiple perms, some referencing the
     * same/overlapping classperms lists so ownership can alias */
    "(classmapping mc mp0 (base (p)))\n"
    "(classmapping mc mp1 (base (q r)))\n"
    "(classmapping mc mp0 (base (q)))\n";

static int run_once(const uint8_t *buf, size_t len)
{
    struct cil_db *db = NULL;
    int rc;

    cil_db_init(&db);
    if (db == NULL)
        return -1;

    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 1); /* allow duplicate decls -> duplicate classmapping teardown */
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, 0);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK) {
        cil_db_destroy(&db);
        return -1;
    }

    /* cil_compile -> cil_post_process -> cil_pre_verify -> tree walk ->
     * __cil_pre_verify_helper (CIL_MAP_CLASS) -> __cil_verify_map_class ->
     * cil_symtab_map/hashtab_map -> __verify_map_perm_classperms ->
     * __cil_verify_classperms. This is the H3 route. */
    rc = cil_compile(db);

    cil_db_destroy(&db);
    return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        cil_set_log_level(CIL_ERR);
        inited = 1;
    }

    if (size == 0)
        return 0;

    /* Carve a control byte that steers how we combine scaffold + payload so
     * libFuzzer owns the map-class shaping without clamping the payload. */
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    size_t slen = sizeof(SCAFFOLD) - 1;

    /* Build a combined buffer: scaffold header then raw fuzz payload. The raw
     * payload is spliced in verbatim (same bytes-to-API mapping as reference). */
    size_t total = slen + plen + 1;
    uint8_t *combined = (uint8_t *)malloc(total);
    if (combined == NULL)
        return 0;

    memcpy(combined, SCAFFOLD, slen);
    if (plen)
        memcpy(combined + slen, payload, plen);
    combined[total - 1] = '\n';

    /* Primary route: scaffolded map-class dialect through full compile. */
    run_once(combined, total);

    /* NEW ROUTE / re-entrant use: drive the SAME fuzz bytes WITHOUT the
     * scaffold (so the raw PoC is still exercised directly on a fresh db),
     * plus a second compile of the combined buffer to probe re-entrant /
     * repeated-use teardown ordering around cil_destroy_classmapping. */
    if (mode & 0x1) {
        /* raw payload alone: keeps the recorded PoC a valid seed */
        run_once(data, size);
    }
    if (mode & 0x2) {
        /* repeat the scaffolded compile to stress idempotent re-use of the
         * same parsed/built state through a distinct db instance */
        run_once(combined, total);
    }

    free(combined);
    return 0;
}