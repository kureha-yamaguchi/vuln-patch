#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Scaffold that forces the classperms/classpermissionset + classmapping
 * dialect to be taken before the fuzzer's own bytes are appended.
 * These declarations create re-declarable keys so that, with
 * multiple_decls enabled, the duplicate-merge path frees a classperms_set
 * while a map perm / classmapping may still reference it -> the
 * cil_resolve_classperms route reads the (possibly) freed backing data. */
static const char PRELUDE[] =
    "(class CLS (perm_a perm_b))\n"
    "(classorder (CLS))\n"
    "(classpermission CPERM)\n"
    "(classpermissionset CPERM ((CLS (perm_a))))\n"
    "(classpermissionset CPERM ((CLS (perm_b))))\n"
    "(classmap MAP (mperm))\n"
    "(classmapping MAP mperm ((CLS (perm_a))))\n"
    "(classmapping MAP mperm (CPERM))\n";

static int run_once(const uint8_t *data, size_t size, int multiple_decls)
{
    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;

    cil_db_init(&db);
    if (db == NULL)
        return 0;

    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, multiple_decls);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    /* Build combined buffer: prelude (forces the dialect/branch) +
     * the raw fuzz bytes spliced in verbatim (keeps the PoC mapping
     * intact so the recorded seed still exercises the parser/resolver). */
    size_t plen = sizeof(PRELUDE) - 1;
    size_t total = plen + size;
    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (buf == NULL) {
        cil_db_destroy(&db);
        return 0;
    }
    memcpy(buf, PRELUDE, plen);
    if (size)
        memcpy(buf + plen, data, size);

    if (cil_add_file(db, "fuzz", (const char *)buf, total) != SEPOL_OK)
        goto exit;

    /* cil_compile drives build_ast -> resolve_ast (cil_resolve_classperms)
     * -> post_process (pre_verify / __cil_verify_classperms). This is the
     * route into the H4 site through the real public API. */
    if (cil_compile(db) != SEPOL_OK)
        goto exit;

    if (cil_build_policydb(db, &pdb) != SEPOL_OK)
        goto exit;

exit:
    free(buf);
    cil_db_destroy(&db);
    sepol_policydb_free(pdb);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        cil_set_log_level(CIL_ERR);
        inited = 1;
    }

    /* Carve a control byte from the fuzz input to choose which
     * duplicate-handling route resolution takes; give the fuzzer the
     * whole range rather than clamping to a "safe" value. */
    int multiple_decls = 1;
    const uint8_t *payload = data;
    size_t payload_size = size;
    if (size >= 1) {
        multiple_decls = (data[0] & 1);
        payload = data + 1;
        payload_size = size - 1;
    }

    /* Primary route: multiple_decls toggled per-input so the redeclared
     * classpermissionset/classmapping in the prelude follows the
     * duplicate-merge free path during resolve. */
    run_once(payload, payload_size, multiple_decls);

    return 0;
}