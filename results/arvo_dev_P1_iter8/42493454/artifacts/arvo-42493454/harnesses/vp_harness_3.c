#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3: __evaluate_map_perm_classperms
 *
 * Root cause: a classmapping resolved inside a failing optional is disabled
 * and its AST subtree is destroyed (cil_destroy_classmapping ->
 * cil_destroy_classperms_list -> cil_destroy_classperms_set). The reset path
 * (cil_reset_ast -> cil_reset_class, CIL_MAP_PERM) keeps the map perm's
 * `classperms` list items alive even though they borrow the destroyed
 * classperms structures. A later pass dereferences the dangling pointer.
 *
 * The PoC's crash site is pre-verify (__cil_verify_map_class ->
 * __verify_map_perm_classperms -> __cil_verify_classperms). This harness
 * steers towards the POST-process twin: __evaluate_map_class ->
 * cil_symtab_map -> __evaluate_map_perm_classperms -> __evaluate_classperms_list.
 * That branch is reached when the dangling map-perm classperms item names a
 * REAL kernel class/perm (CIL_CLASS), which pre-verify skips but post
 * evaluation still walks.
 *
 * Route: cil_add_file + cil_compile (the reference anchor) carry the fuzzed
 * bytes all the way through cil_post_process -> cil_post_db -> __evaluate_map_class.
 * We build a CIL container that:
 *   - declares a real kernel class `file` with a perm,
 *   - declares a map class CM OUTSIDE the optional (survives the reset),
 *   - puts the classmapping CM->(file read) INSIDE an optional,
 *   - puts an unresolvable statement in the same optional to force
 *     disablement, reset, and re-resolution.
 *
 * The map-class name, map-perm name, kernel class name and kernel perm name
 * are all carved from the fuzz bytes (given the whole range), so the fuzzer
 * can explore the CIL_CLASS vs SET vs MAP branches of __cil_verify_classperms
 * and the __evaluate_classperms_list walk in post-db.
 *
 * The trailing fuzz bytes are appended verbatim (same bytes-to-API mapping as
 * the reference harness: raw buffer to cil_add_file) so the recorded PoC
 * remains a valid seed and its mutations keep driving the parser.
 */

/* copy an alnum/underscore token out of the fuzz bytes; fall back if empty */
static void carve_token(char *out, size_t outcap, const uint8_t *src, size_t n,
                        const char *fallback)
{
    size_t w = 0;
    for (size_t i = 0; i < n && w + 1 < outcap; i++) {
        uint8_t c = src[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_') {
            out[w++] = (char)c;
        }
    }
    if (w == 0) {
        size_t f = 0;
        while (fallback[f] && f + 1 < outcap) { out[w++] = fallback[f]; f++; }
    }
    out[w] = '\0';
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;

    if (size < 8)
        return 0;

    /* Carve four controlling identifiers from the leading bytes.
       Give the fuzzer the whole byte range for each field. */
    char kclass[32], kperm[32], mclass[32], mperm[32];
    size_t seg = size / 8;
    if (seg == 0) seg = 1;
    carve_token(kclass, sizeof(kclass), data,             seg, "file");
    carve_token(kperm,  sizeof(kperm),  data + seg,       seg, "read");
    carve_token(mclass, sizeof(mclass), data + 2 * seg,   seg, "CM");
    carve_token(mperm,  sizeof(mperm),  data + 3 * seg,   seg, "mp");

    /* The remaining bytes are spliced in verbatim as additional CIL text,
       preserving the reference harness's raw-buffer mapping so the recorded
       PoC stays a valid seed. */
    const uint8_t *tail = data + 4 * seg;
    size_t tail_len = (4 * seg < size) ? (size - 4 * seg) : 0;

    /* Scaffold: minimum SID prelude so a policy can form, a real kernel class
       with a perm, a map class declared outside the optional, and a
       classmapping + deliberately unresolvable reference inside the optional. */
    const char *prelude =
        "(sid SID)\n"
        "(sidorder (SID))\n"
        "(class ";
    const char *mid1 =
        " (";
    const char *mid2 =
        "))\n"
        "(classorder (";
    const char *mid3 =
        "))\n"
        "(type security_t)\n"
        "(typeattribute cil_gen_require)\n"
        "(roletype object_r security_t)\n"
        "(role object_r)\n"
        "(user system_u)\n"
        "(userrole system_u object_r)\n"
        "(category c0)\n"
        "(categoryorder (c0))\n"
        "(sensitivity s0)\n"
        "(sensitivityorder (s0))\n"
        "(sensitivitycategory s0 (c0))\n"
        "(level sysl (s0))\n"
        "(levelrange sysr sysl sysl)\n"
        "(context sysc (system_u object_r security_t sysr))\n"
        "(sidcontext SID sysc)\n"
        "(classmap ";
    const char *mid4 =
        " (";
    const char *mid5 =
        "))\n"
        "(optional o\n"
        "  (classmapping ";
    const char *mid6 =
        " ";
    const char *mid7 =
        " (";
    const char *mid8 =
        " (";
    const char *mid9 =
        ")))\n"
        "  (typeattributeset undeclared_attr_xyz (undeclared_type_xyz))\n"
        ")\n";

    /* Assemble the CIL document. */
    size_t cap = tail_len + 1024 + sizeof(kclass) + sizeof(kperm) +
                 sizeof(mclass) + sizeof(mperm) * 2;
    char *buf = (char *)malloc(cap);
    if (!buf)
        return 0;

    int off = 0;
    off += snprintf(buf + off, cap - off, "%s", prelude);
    off += snprintf(buf + off, cap - off, "%s", kclass);   /* class name */
    off += snprintf(buf + off, cap - off, "%s", mid1);
    off += snprintf(buf + off, cap - off, "%s", kperm);    /* perm */
    off += snprintf(buf + off, cap - off, "%s", mid2);
    off += snprintf(buf + off, cap - off, "%s", kclass);   /* classorder */
    off += snprintf(buf + off, cap - off, "%s", mid3);
    off += snprintf(buf + off, cap - off, "%s", mclass);   /* classmap name */
    off += snprintf(buf + off, cap - off, "%s", mid4);
    off += snprintf(buf + off, cap - off, "%s", mperm);    /* map perm */
    off += snprintf(buf + off, cap - off, "%s", mid5);
    off += snprintf(buf + off, cap - off, "%s", mclass);   /* classmapping map class */
    off += snprintf(buf + off, cap - off, "%s", mid6);
    off += snprintf(buf + off, cap - off, "%s", mperm);    /* classmapping map perm */
    off += snprintf(buf + off, cap - off, "%s", mid7);
    off += snprintf(buf + off, cap - off, "%s", kclass);   /* real kernel class */
    off += snprintf(buf + off, cap - off, "%s", mid8);
    off += snprintf(buf + off, cap - off, "%s", kperm);    /* real kernel perm */
    off += snprintf(buf + off, cap - off, "%s", mid9);

    if (off < 0)
        off = 0;
    if ((size_t)off >= cap)
        off = (int)cap - 1;

    /* Splice the remaining fuzz bytes verbatim (keeps PoC seed valid and lets
       mutation drive deeper parser state). */
    size_t total = (size_t)off;
    if (tail_len > 0 && total + tail_len < cap) {
        memcpy(buf + total, tail, tail_len);
        total += tail_len;
    }

    /* Drive the anchored API the same way the reference harness does. */
    cil_set_log_level(CIL_ERR);
    cil_db_init(&db);
    if (!db) {
        free(buf);
        return 0;
    }

    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 0);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", (const uint8_t *)buf, total) != SEPOL_OK)
        goto out;

    /* cil_compile runs cil_resolve_ast (optional disablement + reset) and then
       cil_post_process -> cil_post_db -> __evaluate_map_class ->
       cil_symtab_map -> __evaluate_map_perm_classperms (H3 site). */
    if (cil_compile(db) != SEPOL_OK)
        goto out;

    /* If the policy survives post-process, also exercise binary generation. */
    if (cil_build_policydb(db, &pdb) != SEPOL_OK)
        goto out;

out:
    cil_db_destroy(&db);
    if (pdb)
        sepol_policydb_free(pdb);
    free(buf);
    return 0;
}