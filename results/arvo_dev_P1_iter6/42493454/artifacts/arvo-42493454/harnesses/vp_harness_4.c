#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4: cil_resolve_classcommon sibling route.
 *
 * Root cause: a resolved pointer (class->common, class->perms values, or a
 * classperms list) survives destruction of the subtree that owns it, because
 * cil_reset_* does not clear it before an optional-disable re-resolve.
 *
 * This harness drives the SAME bytes-to-API mapping as the reference harness
 * (cil_add_file(db, "fuzz", data, size) then cil_compile), but builds a
 * variant CIL container in-harness that exercises the common/classcommon
 * path: a (common ...) and/or (classcommon ...) statement placed around an
 * optional that gets disabled by an unresolvable reference, forcing
 * cil_resolve_ast to reset and re-run. cil_resolve_classcommon then walks
 * class->perms via cil_symtab_map / hashtab_map over possibly-stale state.
 *
 * The fuzzer owns the placement of the common/classcommon/optional pieces:
 * we splice the raw fuzz bytes directly into the policy text so mutations of
 * the recorded PoC remain valid CIL and explore this dialect.
 *
 * NEW ROUTE vs the accepted set: we do NOT call cil_build_policydb or the
 * sepol_* write path; instead, after a first cil_compile we run a second
 * compile pass on a freshly-built db that re-exercises resolve, so the
 * re-resolution / classcommon route is driven even on the fixed build where
 * the original crash is gone.
 */

static int compile_once(const uint8_t *buf, size_t len)
{
    struct cil_db *db = NULL;

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 1);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    int rc = SEPOL_ERR;
    if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
        goto out;

    /* cil_compile drives build_ast -> resolve_ast (classcommon resolve,
     * optional disable + reset re-resolve) -> post_process (pre_verify,
     * __cil_verify_map_class / __cil_verify_classperms). */
    rc = cil_compile(db);

out:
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

    if (size == 0 || size > (1u << 20))
        return 0;

    /*
     * Build a CIL policy that frames the fuzz bytes inside the
     * common/classcommon + disabled-optional variant.
     *
     * Fixed scaffold provides a minimal valid base so that compilation can
     * progress far enough to resolve classcommon and run pre_verify. The
     * fuzz payload is spliced in as-is (same bytes-to-API mapping as the
     * reference harness: raw bytes become CIL source text), so that:
     *   - mutations keep producing valid-ish CIL that reaches this region;
     *   - the recorded PoC remains a usable seed (it is itself CIL text).
     *
     * Two injection points: once outside the optional (classcommon forcing
     * resolution against a common declared inside a failing optional), and
     * the payload can itself declare the optional/common/classcommon.
     */

    static const char prefix[] =
        "(sid SID)\n"
        "(sidorder (SID))\n"
        "(type a_t)\n"
        "(class CLS (p0 p1 p2))\n"
        "(classorder (CLS))\n"
        "(common COM (c0 c1))\n"
        /* classcommon outside any optional: must stay resolvable across a
         * reset triggered by an optional being disabled below. */
        "(classcommon CLS COM)\n"
        /* An optional whose body references an undeclared name so the
         * resolver disables it and re-runs cil_resolve_ast with a reset. */
        "(optional opt_fuzz\n";

    static const char suffix[] =
        "\n"
        "  (type undeclared_ref_t_in_opt)\n"
        "  (allow a_t undeclared_target_t (CLS (p0)))\n"
        ")\n";

    size_t cap = sizeof(prefix) + sizeof(suffix) + size + 1;
    char *src = (char *)malloc(cap);
    if (!src)
        return 0;

    size_t off = 0;
    memcpy(src + off, prefix, sizeof(prefix) - 1);
    off += sizeof(prefix) - 1;
    memcpy(src + off, data, size);
    off += size;
    memcpy(src + off, suffix, sizeof(suffix) - 1);
    off += sizeof(suffix) - 1;
    src[off] = '\0';

    /* First pass: the variant container that drives classcommon resolution
     * through an optional that is disabled and re-resolved. */
    (void)compile_once((const uint8_t *)src, off);

    /* Second pass: feed the raw fuzz bytes alone, matching the reference
     * harness's exact bytes-to-API mapping so the recorded PoC still reaches
     * its own anchored region unmodified. This re-exercises the resolve /
     * verify walk over whatever the mutated payload declares. */
    (void)compile_once(data, size);

    free(src);
    return 0;
}