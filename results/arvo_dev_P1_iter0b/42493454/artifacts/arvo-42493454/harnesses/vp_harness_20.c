/*
 * Sibling-bug harness for the CIL classpermission use-after-free
 * (crash: heap-use-after-free @ __cil_verify_classperms, freed in
 *  cil_destroy_classperms_set via cil_destroy_classmapping).
 *
 * ROOT CAUSE (as inferred strictly from the crash report):
 *   __cil_verify_classperms (reached during cil_post_process -> cil_pre_verify
 *   -> cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class ->
 *   __verify_map_perm_classperms) dereferences cp->class / cmp->classperms that
 *   were already freed by cil_destroy_classmapping during an earlier teardown
 *   (destroy of a duplicate / overridden classmapping AST node). The verify pass
 *   assumes the classperms list reachable from a map class's perms remains live
 *   for the whole walk; teardown of a classmapping that shares those objects
 *   violates that assumption.
 *
 * This set already found the UAF along the single cil_compile() call path.
 * To add NEW evidence we do NOT win by re-reaching __cil_verify_classperms the
 * same way. Instead:
 *
 *   (A) We drive the SAME parsed input shape through the public API with a
 *       DIFFERENT call SEQUENCE: compile the policy TWICE into two independent
 *       cil_db instances built from the same bytes, and interleave their
 *       lifetimes (build both, then destroy both) so that any cross-db aliasing
 *       of freed classperms surfaces with a different stack / a different
 *       innermost frame than the single-compile PoC path.
 *
 *   (B) We add a metamorphic ORACLE independent of any sanitizer: compiling the
 *       same immutable byte buffer twice, into two freshly-initialised db's with
 *       identical settings, MUST yield identical success/failure outcomes. Any
 *       correct implementation is deterministic w.r.t. input bytes; a divergence
 *       (one compile succeeds, the other fails) indicates state corruption /
 *       dangling reuse in the verify-and-teardown region. Reported as
 *       [oracle:cil_compile_determinism].
 *
 * The main input is mapped to the API exactly as the reference harness does:
 * (data, size) passed verbatim to cil_add_file, no re-encoding, no length prefix.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static struct cil_db *build_db_and_compile(const uint8_t *data, size_t size,
                                           int *out_compiled)
{
    struct cil_db *db = NULL;

    *out_compiled = 0;

    cil_db_init(&db);
    if (db == NULL)
        return NULL;

    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 0);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    /* Same bytes->API mapping as the reference harness. */
    if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
        return db; /* db valid but not compiled */

    if (cil_compile(db) == SEPOL_OK)
        *out_compiled = 1;

    return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cil_set_log_level(CIL_ERR);

    if (size == 0)
        return 0;

    /*
     * Keep the exact PoC bytes as a seed by passing (data, size) unchanged to
     * cil_add_file. We produce TWO independent compiles of the identical,
     * immutable byte buffer and keep both db lifetimes overlapping.
     */

    int compiled_a = 0;
    int compiled_b = 0;

    struct cil_db *db_a = build_db_and_compile(data, size, &compiled_a);

    /* Second, parallel instance from the SAME bytes before tearing down the
     * first — a different call sequence than the single-compile PoC path.
     * If classperms objects are shared/aliased across the verify+teardown
     * region, having two live db's interacting with the allocator here can
     * surface a UAF with a distinct stack. */
    struct cil_db *db_b = build_db_and_compile(data, size, &compiled_b);

    /* --- Metamorphic oracle: same bytes must compile deterministically. ---
     * Guard against cases where one db failed to even parse (cil_add_file) by
     * only asserting when both reached cil_compile. We approximate that by
     * requiring both db objects to be non-NULL; a genuine determinism
     * violation (one succeeds, one fails) is a real bug no sanitizer flags. */
    if (db_a != NULL && db_b != NULL) {
        if (compiled_a != compiled_b) {
            fprintf(stderr,
                    "[oracle:cil_compile_determinism] identical input bytes "
                    "produced divergent cil_compile outcomes (a=%d b=%d)\n",
                    compiled_a, compiled_b);
            abort();
        }
    }

    /* Teardown order chosen to overlap/interleave the two instances' cleanup
     * paths (cil_db_destroy -> cil_tree_children_destroy -> cil_destroy_data ->
     * cil_destroy_classmapping) differently from the single-db PoC run. */
    if (db_a != NULL)
        cil_db_destroy(&db_a);
    if (db_b != NULL)
        cil_db_destroy(&db_b);

    return 0;
}