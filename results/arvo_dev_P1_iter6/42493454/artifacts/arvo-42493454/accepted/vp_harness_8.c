#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a cil_db from the raw fuzz bytes, exactly mirroring the reference
 * harness's byte-to-API mapping (data,size passed verbatim to cil_add_file),
 * then run cil_compile.  Returns the cil_compile result; *built receives the
 * db so the caller owns teardown (cil_db_destroy -> cil_symtab_destroy). */
static int build_and_compile(int multiple_decls, int disable_dontaudit,
                             const uint8_t *data, size_t size,
                             struct cil_db **built)
{
    struct cil_db *db = NULL;
    int rc;

    *built = NULL;

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, disable_dontaudit);
    cil_set_multiple_decls(db, multiple_decls);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK) {
        /* add_file failed: nothing resolved/built, safe to destroy and report. */
        cil_db_destroy(&db);
        return SEPOL_ERR;
    }

    rc = cil_compile(db);

    *built = db;
    return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cil_set_log_level(CIL_ERR);

    if (size == 0)
        return 0;

    /*
     * ROUTE: drive the PoC bytes through cil_compile in two independently
     * allocated databases configured IDENTICALLY, then tear both down with
     * cil_db_destroy.  Teardown walks the map-class perms symtab via
     * cil_symtab_destroy -> cil_symtab_map -> __cil_symtab_destroy_helper,
     * which destroys each map perm's classperms list.  If a disabled optional
     * freed items still referenced by a surviving map perm (the H5 root cause),
     * teardown dereferences freed memory here.
     *
     * The first db is destroyed BEFORE the second is compiled, so the second
     * compile runs against a fresh allocator state where any previously-freed
     * chunk may be re-used -- a sibling path into the same dangling-list region
     * distinct from the pre_verify walk that the recorded crash takes.
     */
    struct cil_db *db_a = NULL;
    int rc_a = build_and_compile(0 /*multiple_decls*/, 0, data, size, &db_a);

    /* Metamorphic oracle: compiling the identical bytes with identical options
     * must yield an identical pass/fail verdict.  Any correct implementation is
     * deterministic here; a divergence means compile left per-db global/resolver
     * state corrupted (e.g. a stale reset that only misbehaves on re-run) -- a
     * bug no sanitizer flags because neither run need crash. */
    struct cil_db *db_check = NULL;
    int rc_check = build_and_compile(0 /*multiple_decls*/, 0, data, size, &db_check);

    if ((rc_a == SEPOL_OK) != (rc_check == SEPOL_OK)) {
        fprintf(stderr,
                "[oracle:cil_compile_determinism] identical input/options gave "
                "differing compile verdicts: %d vs %d\n", rc_a, rc_check);
        /* tear down what we own before aborting */
        cil_db_destroy(&db_a);
        cil_db_destroy(&db_check);
        abort();
    }

    /* Destroy the determinism-check db first: exercises cil_symtab_destroy on
     * the map-class perms symtab of a freshly compiled copy. */
    cil_db_destroy(&db_check);

    /* Now, while db_a is still alive and compiled, build a THIRD db with a
     * DIFFERENT option (multiple_decls enabled) from the same bytes.  This
     * takes a different resolver branch for duplicate declarations, a route
     * the accepted set does not drive, and its teardown independently walks
     * cil_symtab_destroy over any map classes it resolved. */
    struct cil_db *db_b = NULL;
    int rc_b = build_and_compile(1 /*multiple_decls*/, 1 /*disable_dontaudit*/,
                                 data, size, &db_b);
    (void)rc_b;

    /* Teardown order: destroy db_b first, then db_a last.  Each cil_db_destroy
     * drives cil_symtab_map over the map perms symtab (the H5 site). */
    cil_db_destroy(&db_b);
    cil_db_destroy(&db_a);

    return 0;
}