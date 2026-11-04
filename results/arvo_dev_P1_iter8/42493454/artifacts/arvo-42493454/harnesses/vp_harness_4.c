#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Carve a short identifier from fuzz bytes (lowercase letters only), so the
   fuzzer "owns" the perm/class names that drive the CIL_MAP_PERM /
   __evaluate_map_perm_classperms branch. Falls back to a safe default. */
static void carve_ident(char *out, size_t outcap, const uint8_t *data,
                        size_t size, size_t off, size_t want,
                        const char *fallback) {
    size_t j = 0;
    for (size_t i = 0; i < want && (off + i) < size && j + 1 < outcap; i++) {
        uint8_t b = data[off + i];
        char c = (char)('a' + (b % 26));
        out[j++] = c;
    }
    if (j == 0) {
        size_t k = 0;
        while (fallback[k] && k + 1 < outcap) { out[k] = fallback[k]; k++; }
        out[k] = '\0';
        return;
    }
    out[j] = '\0';
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    enum cil_log_level log_level = CIL_ERR;
    int target = SEPOL_TARGET_SELINUX;
    int disable_dontaudit = 0;
    int multiple_decls = 0;
    int disable_neverallow = 0;
    int preserve_tunables = 0;
    int policyvers = POLICYDB_VERSION_MAX;
    int mls = -1;
    int attrs_expand_generated = 0;
    struct cil_db *db = NULL;

    cil_set_log_level(log_level);

    /* Carve two short identifiers (perm name + map class name) from the head
       of the fuzz input. Give the fuzzer the whole range of these fields. */
    char permname[16];
    char mapname[16];
    carve_ident(permname, sizeof(permname), data, size, 0, 3, "pp");
    carve_ident(mapname, sizeof(mapname), data, size, 3, 3, "cm");

    /* Build the H3 scaffold: a map class declared OUTSIDE an optional, a real
       kernel class with a real perm, and a classmapping that maps the map
       perm to the real class, all sitting inside an optional that is forced
       to fail (reference to an undeclared type), so the optional is disabled,
       the AST is reset and re-resolved, and cil_post_db ->
       __evaluate_map_class -> __evaluate_map_perm_classperms walks the
       classperms list whose items may now dangle.

       The raw fuzz bytes (the recorded PoC) are then spliced in unchanged,
       preserving the reference harness's byte-to-API mapping: the whole
       combined buffer is handed to cil_add_file exactly like the reference
       harness hands (data,size) to it. */
    const char *prelude =
        "(class realc (realp))\n"
        "(classorder (realc))\n";

    /* classmap NAME (perm) declared at top level (survives reset) */
    char classmap_decl[96];
    snprintf(classmap_decl, sizeof(classmap_decl),
             "(classmap %s (%s))\n", mapname, permname);

    /* optional with: a classmapping of the map perm to a REAL class/perm
       (non-map, non-set) and an unresolvable statement to disable it. */
    char optblock[256];
    snprintf(optblock, sizeof(optblock),
             "(optional ohtriple\n"
             "  (classmapping %s %s (realc (realp)))\n"
             "  (typeattributeset nope_attr (undeclared_type_xyz))\n"
             ")\n",
             mapname, permname);

    size_t plen = strlen(prelude);
    size_t clen = strlen(classmap_decl);
    size_t olen = strlen(optblock);

    size_t total = plen + clen + olen + size + 1;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf)
        return 0;

    size_t pos = 0;
    memcpy(buf + pos, prelude, plen); pos += plen;
    memcpy(buf + pos, classmap_decl, clen); pos += clen;
    memcpy(buf + pos, optblock, olen); pos += olen;
    /* Splice the raw fuzz bytes in UNCHANGED so the recorded PoC still reaches
       the parser the same way the reference harness delivers it. */
    if (size) {
        memcpy(buf + pos, data, size);
        pos += size;
    }
    buf[pos] = '\0';

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, disable_dontaudit);
    cil_set_multiple_decls(db, multiple_decls);
    cil_set_disable_neverallow(db, disable_neverallow);
    cil_set_preserve_tunables(db, preserve_tunables);
    cil_set_mls(db, mls);
    cil_set_target_platform(db, target);
    cil_set_policy_version(db, policyvers);
    cil_set_attrs_expand_generated(db, attrs_expand_generated);

    if (cil_add_file(db, "fuzz", buf, pos) != SEPOL_OK)
        goto exit;

    /* cil_compile runs: build_ast -> resolve_ast (disables the failing
       optional, resets + re-resolves AST) -> fqn_qualify -> cil_post_process.
       cil_post_process runs cil_pre_verify (the PoC's own crash site) AND
       cil_post_db, which drives __evaluate_map_class ->
       __evaluate_map_perm_classperms over the map class's perm symtab -- the
       H3 route into the same shared-classperms ownership bug. */
    if (cil_compile(db) != SEPOL_OK)
        goto exit;

    /* If compile succeeded, also exercise the second-stage evaluation by
       attempting to build the policydb; this keeps post-db work exercised on
       the fixed build where the crash is gone. */
    {
        sepol_policydb_t *pdb = NULL;
        if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
            sepol_policydb_free(pdb);
        }
    }

exit:
    cil_db_destroy(&db);
    free(buf);
    return 0;
}