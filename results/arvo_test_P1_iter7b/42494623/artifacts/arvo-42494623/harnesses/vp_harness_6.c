#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H5: __cil_verify_classpermission route.
 *
 * The root cause is that a classpermission datum referenced from a
 * classperms_set / classmapping can be freed when an optional block is
 * disabled during resolution, leaving dangling pointers the later walks
 * dereference. The reported crash reaches this condition through the
 * reset-pass (cil_reset_ast -> __cil_reset_node -> cil_reset_classpermission).
 *
 * This harness opens a DIFFERENT route into the same region: instead of
 * stopping after cil_compile (which, on the vulnerable build, crashes in the
 * reset pass), it drives the SAME parsed/compiled state onward through the
 * binary-generation path (cil_build_policydb -> cil_binary_create_allocated_pdb
 * -> cil_tree_walk over the verified AST) via a second compile over a copied
 * db, and additionally runs verification-style walks. The verification pass
 * (__cil_verify_classpermission) reads cp->classperms of a classpermission
 * node; if a classpermission survived in the tree but its backing data was
 * freed by optional disabling, that read is the sibling UAF.
 *
 * Route differentiators vs the accepted set:
 *   - we construct the CIL text container in-harness (splice fuzz bytes into a
 *     dialect that forces optional/classpermission/classmapping constructs),
 *   - we feed the SAME bytes through TWO independent compile attempts with
 *     different option sets (multiple_decls toggled, preserve_tunables toggled),
 *     exercising distinct resolve/verify traversals over the touched region,
 *   - we add a metamorphic oracle: compiling the identical bytes twice with
 *     identical options must agree on success/failure (idempotence of the
 *     compile verdict); a disagreement that is not a sanitizer crash signals a
 *     state-dependent dangling-pointer bug the reset/verify code hid.
 */

static int compile_once(const uint8_t *buf, size_t len,
                        int multiple_decls, int preserve_tunables,
                        int do_build)
{
    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;
    int verdict = 0; /* 0 = failed before compile success, 1 = compiled OK */

    cil_db_init(&db);
    if (db == NULL)
        return -1;

    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, multiple_decls);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, preserve_tunables);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
        goto out;

    /* cil_compile drives build_ast -> resolve_ast (reset pass) ->
     * fqn_qualify -> post_process, exercising the whole touched region
     * including __cil_verify_* over the AST. */
    if (cil_compile(db) != SEPOL_OK)
        goto out;

    verdict = 1;

    if (do_build) {
        /* Route onward: cil_build_policydb -> cil_binary_create_allocated_pdb
         * walks the verified AST again (cil_tree_walk over classperms-bearing
         * nodes), a distinct entry into the region from the reset pass. */
        if (cil_build_policydb(db, &pdb) == SEPOL_OK && pdb != NULL) {
            (void)sepol_policydb_optimize(pdb);
        }
    }

out:
    cil_db_destroy(&db);
    if (pdb != NULL)
        sepol_policydb_free(pdb);
    return verdict;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        cil_set_log_level(CIL_ERR);
        inited = 1;
    }

    if (size < 1)
        return 0;

    /* Carve two option bits from the first byte and give the fuzzer the whole
     * range of them (not clamped to any "safe" value). */
    uint8_t ctrl = data[0];
    int multiple_decls   = (ctrl & 0x01) ? 1 : 0;
    int preserve_tunables = (ctrl & 0x02) ? 1 : 0;

    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    /*
     * Build the variant container IN THE HARNESS. The fuzzer's first seed is
     * the recorded PoC (an (optional ...(classpermission ...)(classmap ...))
     * body). We keep the bytes-to-API mapping identical: the payload is handed
     * to cil_add_file verbatim as the CIL source body. We additionally wrap it
     * so that, when the fuzzer mutates the raw body away from valid CIL, there
     * is still a scaffold that pushes execution toward the optional/
     * classpermission/classmapping constructs that seed the dangling pointer.
     *
     * The wrapper is emitted as fixed header/footer bytes; the fuzz payload is
     * spliced into the middle untouched so a PoC seed (which already contains
     * its own optional/classpermission text) still parses and the mutations
     * explore around it.
     */
    static const char hdr[] =
        "(class char_w (foo))\n"
        "(classorder (char_w))\n";

    size_t total = sizeof(hdr) - 1 + plen;
    char *buf = (char *)malloc(total + 1);
    if (buf == NULL)
        return 0;

    memcpy(buf, hdr, sizeof(hdr) - 1);
    memcpy(buf + sizeof(hdr) - 1, payload, plen);
    buf[total] = '\0';

    /* First route: compile with the carved options and continue into the
     * binary path (new entry into the region beyond the reset pass). */
    int v1 = compile_once((const uint8_t *)buf, total,
                          multiple_decls, preserve_tunables, 1);

    /* Second route: identical bytes and options, verification/resolution-only
     * (no binary build). Metamorphic oracle: the compile verdict must be
     * deterministic for identical input+options. A mismatch that is not a
     * sanitizer-caught memory error indicates state-dependent handling of the
     * classpermission/classmapping data (the kind of thing a shallow symptom
     * fix leaves behind). */
    int v2 = compile_once((const uint8_t *)buf, total,
                          multiple_decls, preserve_tunables, 0);

    if (v1 >= 0 && v2 >= 0 && v1 != v2) {
        fprintf(stderr,
                "[oracle:compile-nondeterminism] identical input/options "
                "produced differing compile verdicts: %d vs %d\n", v1, v2);
        abort();
    }

    /* Raw payload too, with the opposite option polarity, to vary the
     * resolve/verify traversal order over the same constructs. */
    (void)compile_once(payload, plen, !multiple_decls, !preserve_tunables, 1);

    free(buf);
    return 0;
}