/*
# Sibling-bug harness for the libsepol/cil classperms verification UAF.
#
# Root cause (from the crash report): __cil_verify_classperms (and its map
# sibling __verify_map_perm_classperms) walk cil_perm->classperms /
# cil_classperms_set structures that may have been freed earlier during
# AST destruction (cil_destroy_classperms_set -> cil_destroy_classmapping).
# The verification pass reaches a dangling pointer because map-class / perm
# linkage can outlive the backing classmapping data.
#
# The original PoC-driven path reaches the fault via cil_compile() ->
# cil_post_process() -> cil_pre_verify() in a single compile.  That path is
# already covered.  To add new evidence we instead:
#
#  (1) Run cil_compile() TWICE against two cil_db instances built from the
#      SAME fuzzed source.  cil_compile() internally frees the parse tree and
#      mutates / reorders the AST, and (depending on content) re-entrant or
#      repeated compilation of structurally-identical input exercises the
#      classperms linkage along a different allocation history than a single
#      compile -- so if a dangling classperms pointer survives, the stack to
#      __cil_verify_classperms differs from the recorded one.
#
#  (2) Add a metamorphic oracle: compiling the identical byte sequence into
#      two independent cil_db objects must yield the SAME success/failure
#      verdict.  Any correct implementation is deterministic here; a verdict
#      that disagrees between two identical runs signals state that leaked
#      across db instances (e.g. a shared/dangling classperms reference),
#      which is exactly the class of fault the reported UAF stems from.
#      That divergence is reported where no sanitizer fires.
#
# We keep the reference harness's byte-to-API mapping: (data,size) is passed
# verbatim to cil_add_file(), so the recorded PoC remains a valid seed.
*/

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static struct cil_db *build_and_compile(const uint8_t *data, size_t size,
                                        int *compiled_ok)
{
    struct cil_db *db = NULL;

    *compiled_ok = 0;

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

    if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
        return db; /* add failed: compiled_ok stays 0 */

    if (cil_compile(db) == SEPOL_OK)
        *compiled_ok = 1;

    return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    enum cil_log_level log_level = CIL_ERR;

    cil_set_log_level(log_level);

    if (size == 0)
        return 0;

    /* First compile: anchors the recorded PoC through cil_compile() ->
     * cil_post_process() -> cil_pre_verify() -> __cil_verify_map_class ->
     * __cil_verify_classperms, exactly the crashing region. */
    int ok_a = 0;
    struct cil_db *db_a = build_and_compile(data, size, &ok_a);

    /* Second compile of identical input into a fresh db.  If any classperms
     * / map linkage leaked across the first compile's destruction of its
     * parse tree, this independent run drives the verifier over state with a
     * different allocation history -> a sibling stack to the same fault. */
    int ok_b = 0;
    struct cil_db *db_b = build_and_compile(data, size, &ok_b);

    /* Metamorphic oracle: identical bytes, independent db instances, no
     * shared global state -> the compile verdict must agree.  Divergence
     * means non-deterministic verification state (the symptom underlying the
     * reported classperms UAF), caught where no sanitizer would fire. */
    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:cil_compile_determinism] identical input produced "
                "different compile verdicts (%d vs %d)\n", ok_a, ok_b);
        abort();
    }

    /* If both compiled, push the verified db further through binary build to
     * exercise cil_binary / policydb paths that also walk the AST. */
    if (ok_a && db_a != NULL) {
        sepol_policydb_t *pdb = NULL;
        if (cil_build_policydb(db_a, &pdb) == SEPOL_OK) {
            (void)sepol_policydb_optimize(pdb);
        }
        sepol_policydb_free(pdb);
    }

    cil_db_destroy(&db_a);
    cil_db_destroy(&db_b);

    return 0;
}