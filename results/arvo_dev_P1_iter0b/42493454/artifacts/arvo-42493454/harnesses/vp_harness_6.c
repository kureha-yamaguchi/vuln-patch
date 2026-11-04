#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-bug harness for the heap-use-after-free rooted in the
 * cil_destroy_classperms_* / cil_pre_verify (__cil_verify_classperms)
 * interaction.
 *
 * Root cause: classperms data referenced by map-class perms can be freed
 * (cil_destroy_classmapping -> cil_destroy_classperms_list) while a
 * verify/reset walk still holds a pointer into it.  The reported crash walks
 * exactly one path (cil_compile -> cil_post_process -> cil_pre_verify ->
 * __cil_verify_map_class -> hashtab_map -> __verify_map_perm_classperms ->
 * __cil_verify_classperms).
 *
 * Here we drive the SAME PoC-shaped bytes into the region through a different
 * call SEQUENCE, so the stack to any fault differs from the recorded one:
 *   - compile into TWO independent databases from identical bytes,
 *   - continue past cil_compile into cil_build_policydb for each,
 *   - and add a determinism oracle: two independent compiles of identical
 *     input must reach the same verdict.  A divergence is impossible for any
 *     correct implementation and would reveal state leaking across the
 *     touched destroy/verify code (e.g. a fix that only sometimes suppresses
 *     the dangling reference).
 */

static int compile_once(const uint8_t *data, size_t size,
                        int do_policydb)
{
    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;
    int verdict = 0; /* 0 = failed before compile ok; 1 = compile ok */

    cil_db_init(&db);
    if (db == NULL)
        return -1;

    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 0);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
        cil_db_destroy(&db);
        return -1;
    }

    /* This is the call that drives cil_post_process -> cil_pre_verify ->
     * __cil_verify_map_class -> __cil_verify_classperms. */
    if (cil_compile(db) != SEPOL_OK) {
        verdict = 0;
        goto out;
    }
    verdict = 1;

    if (do_policydb) {
        /* Continue deeper: cil_build_policydb walks the AST again
         * (cil_binary_create_allocated_pdb -> cil_tree_walk), a different
         * entry into the region than the pre-verify walk. */
        if (cil_build_policydb(db, &pdb) == SEPOL_OK && pdb != NULL) {
            (void)sepol_policydb_optimize(pdb);
        }
    }

out:
    if (pdb != NULL)
        sepol_policydb_free(pdb);
    cil_db_destroy(&db);
    return verdict;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    cil_set_log_level(CIL_ERR);

    /* Keep the PoC bytes-to-API mapping identical to the reference harness:
     * pass (data, size) straight to cil_add_file, no re-encoding. */

    /* First compile: full depth (compile + build policydb).  This exercises
     * the verify walk and then the binary walk back-to-back, a call order the
     * original harness does not use for the same bytes. */
    int v1 = compile_once(data, size, 1);

    /* Second, independent compile of the SAME bytes.  Fresh db each time, so
     * the only thing shared is the global library/allocator state that the
     * destroy paths touch.  A different verdict here would mean the touched
     * destroy/verify code left behind cross-run state. */
    int v2 = compile_once(data, size, 0);

    /* Determinism oracle: identical input, independent databases, must agree.
     * -1 means "rejected before compile" (parser), which is also deterministic
     * and comparable.  Any mismatch is a genuine implementation invariant
     * violation that no sanitizer reports. */
    if (v1 != v2) {
        fprintf(stderr,
                "[oracle:compile-determinism] two independent compiles of "
                "identical input disagreed: first=%d second=%d\n",
                v1, v2);
        abort();
    }

    return 0;
}