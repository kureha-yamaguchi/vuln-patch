/*
 * Variant-analysis harness for libsepol/CIL.
 *
 * Root cause under study: __cil_verify_classperms (and the whole
 * cil_post_process -> cil_pre_verify -> ... verification walk) operates on
 * classperms/classmapping data that can be freed while still referenced
 * (heap-use-after-free). The original crash was reached through a single
 * cil_compile() call on one db.
 *
 * This harness deliberately does NOT re-walk the original path first. Instead
 * it opens a DIFFERENT route into the same region:
 *
 *   - It compiles the SAME input bytes into TWO independent cil_db objects.
 *   - It drives idempotence / determinism oracles across them: the same source
 *     text must either compile for both or fail for both, and must produce
 *     byte-identical binary policy when it does compile. A fix that merely
 *     suppresses the UAF symptom (e.g. by leaving a dangling reference but not
 *     dereferencing it) could leave the two runs disagreeing — a divergence no
 *     sanitizer flags.
 *   - It also reuses a single db across a second cil_build_policydb()/write
 *     cycle to exercise re-entrant use of the post-process / verification
 *     machinery (cil_tree_walk, cil_symtab_map, hashtab_map) on already-built
 *     state, a call order the reference harness never performs.
 *
 * All work goes through the project's real public API only.
 */

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Compile a fresh db from the given bytes; on success produce a written
 * binary policy image into *out_buf / *out_len (malloc'd, caller frees).
 * Returns SEPOL_OK only if the full pipeline succeeded. */
static int compile_and_write(const uint8_t *data, size_t size,
                             char **out_buf, size_t *out_len,
                             int do_second_cycle)
{
    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;
    struct sepol_policy_file *pf = NULL;
    FILE *memf = NULL;
    int rc = SEPOL_ERR;

    *out_buf = NULL;
    *out_len = 0;

    cil_set_log_level(CIL_ERR);

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 0);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
        goto out;

    /* Anchored path: cil_compile() drives build_ast -> resolve_ast ->
     * fqn_qualify -> cil_post_process -> cil_pre_verify -> cil_tree_walk ->
     * __cil_pre_verify_helper -> __cil_verify_map_class -> cil_symtab_map ->
     * hashtab_map -> __verify_map_perm_classperms -> __cil_verify_classperms. */
    if (cil_compile(db) != SEPOL_OK)
        goto out;

    if (cil_build_policydb(db, &pdb) != SEPOL_OK)
        goto out;

    /* Sibling / re-entrant exercise: build the policydb a SECOND time from the
     * same compiled db. This re-touches the post/verify state and any
     * structures the first build may have mutated — a call order the reference
     * harness never performs. */
    if (do_second_cycle) {
        sepol_policydb_t *pdb2 = NULL;
        if (cil_build_policydb(db, &pdb2) == SEPOL_OK && pdb2 != NULL) {
            sepol_policydb_free(pdb2);
        }
    }

    {
        char *buf = NULL;
        size_t len = 0;
        memf = open_memstream(&buf, &len);
        if (memf == NULL)
            goto out;

        if (sepol_policy_file_create(&pf) != 0)
            goto out;
        sepol_policy_file_set_fp(pf, memf);

        if (sepol_policydb_write(pdb, pf) != 0)
            goto out;

        fflush(memf);
        fclose(memf);
        memf = NULL;

        *out_buf = buf;   /* ownership transferred */
        *out_len = len;
        rc = SEPOL_OK;
    }

out:
    if (memf != NULL)
        fclose(memf);
    if (pf != NULL)
        sepol_policy_file_free(pf);
    if (pdb != NULL)
        sepol_policydb_free(pdb);
    if (db != NULL)
        cil_db_destroy(&db);
    return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (1u << 20))
        return 0;

    /* Keep the reference harness's bytes-to-API mapping exactly: the raw
     * (data, size) are handed to cil_add_file(). We simply route them through
     * the pipeline twice, into two independent db objects. */

    char *buf_a = NULL, *buf_b = NULL;
    size_t len_a = 0, len_b = 0;
    int rc_a, rc_b;

    rc_a = compile_and_write(data, size, &buf_a, &len_a, /*second_cycle=*/1);
    rc_b = compile_and_write(data, size, &buf_b, &len_b, /*second_cycle=*/0);

    /* Oracle 1: determinism of acceptance.
     * The same immutable source bytes, compiled with identical settings, must
     * either succeed in both runs or fail in both. A difference here means the
     * verification/post-process walk made a decision dependent on freed or
     * uninitialised memory (the hallmark of the UAF root cause) rather than on
     * the input. No sanitizer reports a merely-divergent accept/reject. */
    if (rc_a != rc_b) {
        fprintf(stderr,
                "[oracle:compile-determinism] same input gave different "
                "compile results: run_a=%d run_b=%d (size=%zu)\n",
                rc_a, rc_b, size);
        abort();
    }

    /* Oracle 2: determinism of the produced binary policy.
     * When both runs succeed, the written policy image must be byte-identical.
     * Divergence implies the post-process / binary-create path read data whose
     * contents or lifetime were not fully determined by the input — again the
     * signature of a dangling/reused classperms reference. */
    if (rc_a == SEPOL_OK && rc_b == SEPOL_OK) {
        if (len_a != len_b) {
            fprintf(stderr,
                    "[oracle:policy-length] same input produced differing "
                    "policy sizes: %zu vs %zu\n", len_a, len_b);
            abort();
        }
        if (buf_a != NULL && buf_b != NULL &&
            memcmp(buf_a, buf_b, len_a) != 0) {
            fprintf(stderr,
                    "[oracle:policy-bytes] same input produced differing "
                    "policy content (len=%zu)\n", len_a);
            abort();
        }
    }

    free(buf_a);
    free(buf_b);
    return 0;
}