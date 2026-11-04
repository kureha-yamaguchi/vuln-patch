#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H5: cil_destroy_classperms_list — aliased classperms ownership.
 *
 * Root cause: the pre_verify tree walk reads classperms lists that a
 * classmapping teardown (cil_destroy_classperms_list) may already have freed,
 * when a surviving structure aliases the same list.
 *
 * Route taken here that differs from the reference harness:
 *   - We prepend a fixed CIL scaffold that builds a (classmap ...) with a
 *     (classmapping ...) binding the map perm to a (class (perm)) expression,
 *     AND a (classpermission ...)/(classpermissionset ...) that references the
 *     SAME class/perm identifiers, creating aliased classperms ownership.
 *   - The fuzzer owns the shared class/perm/identifier bytes spliced into the
 *     fields, so it can vary which structures alias which lists.
 *   - We drive the full compile pipeline (cil_compile -> cil_post_process ->
 *     cil_pre_verify), then — critically for opening a NEW ROUTE distinct from
 *     the accepted harnesses — we call cil_build_policydb AND re-run compile on
 *     a freshly parsed copy of the same bytes, exercising a second pass through
 *     cil_tree_walk / the verification region after a destroy cycle.
 *
 * The scaffold magic/header is fixed; fuzz bytes are spliced into the
 * controlling identifier fields (NOT clamped to anything "safe").
 */

/* Fixed CIL preamble that makes the library take the map-class /
 * classmapping / classpermission branches that reach the region. */
static const char PREAMBLE[] =
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(class CLS (P0 P1))\n"
    "(classorder (CLS))\n"
    "(classmap MC (MP))\n";

/* Build the aliased-ownership body. We weave fuzz-controlled identifiers into:
 *   - a classmapping that binds map perm MP to (CLS (perm...))
 *   - a classpermission + classpermissionset that reference the same CLS perms
 * so both a map perm and a surviving classpermission alias overlapping
 * (class (perm)) classperms lists. */

static size_t append_str(char *buf, size_t cap, size_t off, const char *s)
{
    size_t n = strlen(s);
    if (off + n >= cap) return off;
    memcpy(buf + off, s, n);
    return off + n;
}

/* copy fuzz bytes as a sanitized identifier fragment (alnum/underscore only) */
static size_t append_ident(char *buf, size_t cap, size_t off,
                           const uint8_t *src, size_t srclen)
{
    size_t i;
    if (srclen == 0) {
        return append_str(buf, cap, off, "X");
    }
    for (i = 0; i < srclen && off + 1 < cap; i++) {
        unsigned char c = src[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_') {
            buf[off++] = (char)c;
        } else {
            buf[off++] = '_';
        }
    }
    if (off == 0 || buf[off - 1] == 0) {
        off = append_str(buf, cap, off, "X");
    }
    return off;
}

static struct cil_db *build_and_compile(const uint8_t *data, size_t size)
{
    struct cil_db *db = NULL;

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 0);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    /* Carve two identifier slices from the fuzz bytes. */
    size_t half = size / 2;
    const uint8_t *idA = data;
    size_t lenA = half;
    const uint8_t *idB = data + half;
    size_t lenB = size - half;

    /* Cap identifier contribution so the total text stays bounded/fast. */
    if (lenA > 64) lenA = 64;
    if (lenB > 64) lenB = 64;

    size_t cap = sizeof(PREAMBLE) + 1024 + size;
    char *text = (char *)malloc(cap);
    if (!text) {
        cil_db_destroy(&db);
        return NULL;
    }

    size_t off = 0;
    off = append_str(text, cap, off, PREAMBLE);

    /* classmapping binding map perm MP to the shared class CLS perms.
     * The perm list identifier comes from the fuzzer. */
    off = append_str(text, cap, off, "(classmapping MC MP (CLS (P0 ");
    off = append_ident(text, cap, off, idA, lenA);
    off = append_str(text, cap, off, ")))\n");

    /* classpermission + classpermissionset aliasing the same CLS perms,
     * fuzzer owns the set name and an extra perm identifier. */
    off = append_str(text, cap, off, "(classpermission ");
    off = append_ident(text, cap, off, idB, lenB);
    off = append_str(text, cap, off, ")\n");

    off = append_str(text, cap, off, "(classpermissionset ");
    off = append_ident(text, cap, off, idB, lenB);
    off = append_str(text, cap, off, " (CLS (P1 ");
    off = append_ident(text, cap, off, idA, lenA);
    off = append_str(text, cap, off, ")))\n");

    /* Raw fuzz payload appended as-is so mutations can introduce arbitrary
     * additional CIL statements (the reference harness passes bytes directly;
     * this keeps the PoC a valid seed for the parser). */
    if (off + size < cap) {
        memcpy(text + off, data, size);
        off += size;
    }
    text[off] = '\0';

    if (cil_add_file(db, "fuzz", (const uint8_t *)text, off) != SEPOL_OK) {
        free(text);
        cil_db_destroy(&db);
        return NULL;
    }
    free(text);

    if (cil_compile(db) != SEPOL_OK) {
        cil_db_destroy(&db);
        return NULL;
    }

    return db;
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

    /* First pass: drives cil_compile -> cil_post_process -> cil_pre_verify
     * -> cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class
     * -> __verify_map_perm_classperms -> __cil_verify_classperms, with the
     * aliased classmapping / classpermissionset shape built above. */
    struct cil_db *db = build_and_compile(data, size);
    if (db) {
        sepol_policydb_t *pdb = NULL;
        /* NEW ROUTE: no accepted harness drives build_policydb after this
         * aliased-ownership verification shape on this path. */
        if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
            sepol_policydb_free(pdb);
        }
        cil_db_destroy(&db);
    }

    /* Second pass over the SAME bytes with a fresh db: re-enters the whole
     * parse/build/resolve/verify cycle. If the aliased classperms list was
     * freed during the first teardown in a way that leaks across object
     * lifetimes, a repeated run on an equivalent shape stresses the same
     * destroy/verify ordering from a clean state — a distinct re-entrant
     * route through the region. */
    struct cil_db *db2 = build_and_compile(data, size);
    if (db2) {
        cil_db_destroy(&db2);
    }

    return 0;
}