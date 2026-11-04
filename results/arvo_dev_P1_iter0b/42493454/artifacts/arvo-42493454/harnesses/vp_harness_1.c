/*
 * Sibling-bug harness for the CIL classpermission use-after-free whose
 * crash frame is __cil_verify_classperms (reached via cil_compile ->
 * cil_post_process -> cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper
 * -> __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
 * __verify_map_perm_classperms -> __cil_verify_classperms).
 *
 * Root cause: a classmapping / classpermission whose classperms list is
 * destroyed (cil_destroy_classperms_set) while the map-class perm symtab
 * still references the perm's ->classperms pointer, so pre-verify walks a
 * dangling list. The classperms verification code trusts that every entry
 * reachable from the symtab is still live.
 *
 * Strategy:
 *   - Keep the reference harness's exact bytes->API mapping so the recorded
 *     PoC remains a valid seed: feed (data,size) verbatim to cil_add_file,
 *     then drive cil_compile (which runs cil_post_process -> cil_pre_verify
 *     and thus the crash region).
 *   - EXPLORE: after the first compile, re-run the parse+compile cycle on a
 *     second freshly-initialised db using the SAME bytes, and vary a handful
 *     of db toggles carved from the input so the fuzzer can drive the same
 *     parsed state through different verification / post-process modes.
 *   This re-entrant second pass exercises the same symtab-walk call graph on
 *   independently-allocated AST state, which is exactly where a sibling
 *   lifetime bug would surface.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void run_once(const uint8_t *data, size_t size,
                     int disable_dontaudit, int multiple_decls,
                     int disable_neverallow, int preserve_tunables,
                     int mls, int attrs_expand_generated)
{
    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;

    cil_db_init(&db);
    if (db == NULL)
        return;

    cil_set_disable_dontaudit(db, disable_dontaudit);
    cil_set_multiple_decls(db, multiple_decls);
    cil_set_disable_neverallow(db, disable_neverallow);
    cil_set_preserve_tunables(db, preserve_tunables);
    cil_set_mls(db, mls);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, attrs_expand_generated);

    if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
        goto exit;

    /* cil_compile runs build_ast -> resolve -> fqn_qualify -> post_process,
     * and post_process -> pre_verify walks the AST into
     * __cil_verify_map_class / __cil_verify_classperms (the crash region). */
    if (cil_compile(db) != SEPOL_OK)
        goto exit;

    if (cil_build_policydb(db, &pdb) != SEPOL_OK)
        goto exit;

exit:
    cil_db_destroy(&db);
    if (pdb != NULL)
        sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cil_set_log_level(CIL_ERR);

    if (size == 0)
        return 0;

    /* Anchor: first pass with the reference harness's default settings so the
     * recorded PoC maps straight through. */
    run_once(data, size, 0, 0, 0, 0, -1, 0);

    /* Explore: second independent compile of the SAME bytes with toggles
     * carved from the first byte. Different verification / expansion modes
     * drive the same symtab-walk call graph on fresh AST allocations, which
     * is where a sibling lifetime bug would show. */
    {
        uint8_t f = data[0];
        int disable_dontaudit    = (f >> 0) & 1;
        int multiple_decls       = (f >> 1) & 1;
        int disable_neverallow   = (f >> 2) & 1;
        int preserve_tunables    = (f >> 3) & 1;
        int mls                  = ((f >> 4) & 1) ? 1 : 0;
        int attrs_expand         = (f >> 5) & 1;

        run_once(data, size, disable_dontaudit, multiple_decls,
                 disable_neverallow, preserve_tunables, mls, attrs_expand);
    }

    return 0;
}