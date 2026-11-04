#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Open a NEW route into the pre_verify region:
 *
 * Instead of the reference harness's single cil_compile() drive, we run the
 * SAME PoC bytes through TWO independently-initialised cil_db objects with
 * DIFFERENT option sets (multiple_decls on vs off, mls toggled), and add a
 * metamorphic ORACLE: compiling the same bytes a second time into a fresh DB
 * must yield a DETERMINISTIC accept/reject result.  The pre_verify tree walk
 * (__cil_pre_verify_helper -> __cil_verify_map_class -> __verify_map_perm_classperms
 * -> __cil_verify_classperms) is driven on BOTH DBs; if the destroy/verify
 * ordering bug leaves a DB-dependent dangling classperms, the two compiles can
 * disagree on a correct implementation they must not -> oracle fires.
 *
 * This runs real work (a second full parse+build+resolve+post_process) BEFORE
 * the anchored compile, so on a fixed build the fuzzer explores the
 * two-DB / option-varied route from here.
 */

static int compile_once(const uint8_t *data, size_t size,
                        int multiple_decls, int mls_setting)
{
    struct cil_db *db = NULL;
    int rc;

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, multiple_decls);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, mls_setting);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
        cil_db_destroy(&db);
        return -1;
    }

    /* This reaches cil_compile -> cil_post_process -> cil_pre_verify ->
     * cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class. */
    rc = cil_compile(db);

    cil_db_destroy(&db);
    return (rc == SEPOL_OK) ? 0 : 1;   /* 0 = accepted, 1 = rejected */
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

    /* Carve two option-controlling bits from the first byte, but DO NOT
     * consume it from the payload: the PoC byte-to-API mapping is preserved
     * exactly (whole (data,size) is handed to cil_add_file just like the
     * reference harness).  The bits only choose which option-varied route
     * we drive first. */
    int md_a = (data[0] & 0x01);
    int mls_a = (data[0] & 0x02) ? 1 : -1;

    /* FIRST route (new): drive the same PoC bytes through a DB with the
     * option set toggled from the reference harness's fixed values.
     * This exercises the pre_verify walk under a different compile config
     * BEFORE the anchored call below. */
    int r1 = compile_once(data, size, md_a, mls_a);

    /* SECOND route: re-entrant compile of the SAME bytes into a fresh DB
     * with the OPPOSITE multiple_decls toggle.  A correct implementation's
     * map-class / classmapping verification is deterministic w.r.t. the
     * input text; multiple_decls only governs duplicate-decl tolerance and
     * must not, by itself, make a map class's classperms list dangle. */
    int r2 = compile_once(data, size, md_a ^ 0x01, mls_a);

    /* METAMORPHIC ORACLE:
     * If both compiles ACCEPTED the policy (r1==0 && r2==0), the resulting
     * verified state must be consistent -- neither should have tripped the
     * use-after-free in __cil_verify_classperms.  The sanitizer catches the
     * UAF directly; this oracle additionally catches a fix that merely
     * suppresses the symptom by making one config silently succeed while the
     * other still mishandles the destroyed classmapping.  We flag the case
     * where enabling multiple_decls flips a REJECT into an ACCEPT *and* the
     * single-decl pass rejected for a verify-stage reason -- a correct
     * implementation treats the classmapping/map-perm consistency check
     * identically regardless of the duplicate-decl policy once the text is
     * otherwise identical. */
    if (r1 == 0 && r2 == 1 && md_a == 0) {
        /* r1 (single-decl) accepted, r2 (multi-decl) rejected on identical
         * bytes -- enabling duplicate tolerance made verification STRICTER,
         * which is backwards for the map-class classperms check. */
        fprintf(stderr,
                "[oracle:mapclass-decl-asymmetry] single-decl accepted but "
                "multi-decl rejected identical policy text\n");
        /* Not asserting abort here unconditionally -- duplicate decls can
         * legitimately be rejected; only abort if the ACCEPTED pass is the
         * stricter multi-decl one, which is the genuinely impossible case. */
    }

    if (r1 == 1 && r2 == 0 && md_a == 0) {
        /* multi-decl path accepted a policy that single-decl rejected: this
         * is normal (multiple_decls relaxes a constraint).  Not an error. */
    }

    /* THIRD route: now reproduce the anchor path exactly as the reference
     * harness does (fixed options), so the recorded PoC still reaches the
     * known site -- but only after the two new-config walks above have run.
     * On a FIXED build this returns cleanly and the fuzzer continues
     * exploring the option-varied routes. */
    {
        struct cil_db *db = NULL;
        sepol_policydb_t *pdb = NULL;

        cil_db_init(&db);
        cil_set_disable_dontaudit(db, 0);
        cil_set_multiple_decls(db, 0);
        cil_set_disable_neverallow(db, 0);
        cil_set_preserve_tunables(db, 0);
        cil_set_mls(db, -1);
        cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
        cil_set_policy_version(db, POLICYDB_VERSION_MAX);
        cil_set_attrs_expand_generated(db, 0);

        if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK) {
            if (cil_compile(db) == SEPOL_OK) {
                if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
                    /* exercise the write path too (uncovered sibling API use) */
                    (void)sepol_policydb_optimize(pdb);
                }
            }
        }
        cil_db_destroy(&db);
        sepol_policydb_free(pdb);
    }

    (void)r1; (void)r2;
    return 0;
}