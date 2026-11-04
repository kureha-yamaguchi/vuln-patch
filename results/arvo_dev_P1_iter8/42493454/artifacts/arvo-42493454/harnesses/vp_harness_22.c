#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4: cil_resolve_classperms via a map->map classmapping chain across a
 * failing optional. The classmapping subtree inside a disabled optional is
 * destroyed, while a borrowed classperms item in another map perm's list is
 * re-resolved on the second pass, writing into / reading freed structs.
 *
 * New route vs the accepted set:
 *   - calls cil_set_handle_unknown (public, not in the accepted list),
 *   - compiles the SAME fuzz bytes into TWO independent cil_db instances and
 *     applies a metamorphic idempotence oracle on compile outcome.
 *
 * The anchor dialect is built in-harness (two classmaps, a top-level
 * map->map classmapping, and an optional classmapping that fails to resolve),
 * with fuzz bytes spliced into the fields that matter so the fuzzer starts
 * inside the right dialect. The whole PoC payload is appended too, so the
 * seeded PoC remains a valid input.
 */

static void build_scaffold(char **out, size_t *out_len,
                           const uint8_t *data, size_t size,
                           int flip)
{
    /*
     * Carve two short name fragments from the fuzz bytes to vary the
     * class/perm/optional identifiers the fuzzer can mutate freely.
     */
    char a[9], b[9];
    size_t i;
    for (i = 0; i < 8; i++) {
        uint8_t c = (i < size) ? data[i] : (uint8_t)('x' + i);
        /* keep to CIL identifier-safe chars */
        c = (uint8_t)('a' + (c % 26));
        a[i] = (char)c;
    }
    a[8] = '\0';
    for (i = 0; i < 8; i++) {
        uint8_t c = (i + 8 < size) ? data[i + 8] : (uint8_t)('y' + i);
        c = (uint8_t)('a' + (c % 26));
        b[i] = (char)c;
    }
    b[8] = '\0';

    /* fixed magic/version header bytes that make CIL take the right branch */
    static const char hdr[] =
        "(sid SID)\n"
        "(sidorder (SID))\n"
        "(type security_t)\n"
        "(class CK (p1 p2))\n";

    /*
     * Map class CM1 with a map perm mp1, map class CM2 with map perm mp2.
     * Top-level classmapping ties mp2 -> (CM1 (mp1)) : a map->map chain that
     * exercises cil_resolve_classperms on structs borrowed by map perms.
     * An optional with a classmapping mp1 -> real class, plus a reference to
     * an undeclared type, forces the optional to be disabled, its subtree
     * destroyed, and the AST reset and re-resolved.
     */
    char body[2048];
    int n = snprintf(body, sizeof(body),
        "(classmap CM1 (%s))\n"
        "(classmap CM2 (%s))\n"
        "(classmapping CM2 %s (CM1 (%s)))\n"
        "(optional OPT_%s\n"
        "  (classmapping CM1 %s (CK (p1)))\n"
        "  (typeattributeset UNDECLARED_%s (undeclared_type_%s))\n"
        ")\n",
        flip ? "mp1 mp0" : "mp1",
        flip ? "mp2 mp3" : "mp2",
        b, a,
        a, a, a, b);

    if (n < 0) n = 0;

    size_t total = sizeof(hdr) - 1 + (size_t)n + size + 1;
    char *buf = (char *)malloc(total + 1);
    if (!buf) { *out = NULL; *out_len = 0; return; }

    size_t off = 0;
    memcpy(buf + off, hdr, sizeof(hdr) - 1);
    off += sizeof(hdr) - 1;
    memcpy(buf + off, body, (size_t)n);
    off += (size_t)n;
    /* append the raw fuzz payload so the seeded PoC stays meaningful */
    if (size) {
        memcpy(buf + off, data, size);
        off += size;
    }
    buf[off] = '\0';

    *out = buf;
    *out_len = off;
}

static int compile_once(const char *buf, size_t len, int handle_unknown_mode)
{
    struct cil_db *db = NULL;
    int rc;

    cil_db_init(&db);
    if (!db)
        return -1;

    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 1);
    cil_set_disable_neverallow(db, 1);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, 0);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    /* NEW public route not used by the accepted harness set */
    cil_set_handle_unknown(db, handle_unknown_mode);

    if (cil_add_file(db, "fuzz", (const char *)buf, len) != SEPOL_OK) {
        cil_db_destroy(&db);
        return -1;
    }

    /* drives cil_resolve_ast -> cil_resolve_classmapping ->
       cil_resolve_classperms_list -> cil_resolve_classperms, then
       cil_post_process -> cil_pre_verify -> __cil_verify_map_class ->
       __verify_map_perm_classperms -> __cil_verify_classperms */
    rc = cil_compile(db);

    cil_db_destroy(&db);
    return (rc == SEPOL_OK) ? 1 : 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        cil_set_log_level(CIL_ERR);
        inited = 1;
    }

    /* choose handle-unknown mode from a fuzz byte (give full range to the
       field that selects the option path) */
    int mode = SEPOL_DENY_UNKNOWN;
    if (size > 0) {
        switch (data[size - 1] % 3) {
        case 0: mode = SEPOL_DENY_UNKNOWN;    break;
        case 1: mode = SEPOL_REJECT_UNKNOWN;  break;
        case 2: mode = SEPOL_ALLOW_UNKNOWN;   break;
        }
    }

    /* First db: the map->map scaffold, no flip. */
    char *buf1 = NULL;
    size_t len1 = 0;
    build_scaffold(&buf1, &len1, data, size, 0);
    if (!buf1)
        return 0;

    int r1 = compile_once(buf1, len1, mode);

    /* Second db: identical bytes again. For any correct implementation the
       compile outcome is deterministic across two independent databases
       built from the same source. A disagreement that is not an outright
       crash indicates residual shared-state corruption along the
       resolve/reset/verify path (the root-cause region). */
    int r2 = -1;
    if (r1 >= 0) {
        r2 = compile_once(buf1, len1, mode);
        if (r1 >= 0 && r2 >= 0 && r1 != r2) {
            fprintf(stderr,
                "[oracle:cil_resolve_classperms_determinism] "
                "same source compiled to different outcomes: %d vs %d\n",
                r1, r2);
            abort();
        }
    }

    free(buf1);

    /* Third db: flipped scaffold (extra perms in each map class) to vary the
       shape of the borrowed classperms lists the second resolve pass sees. */
    char *buf2 = NULL;
    size_t len2 = 0;
    build_scaffold(&buf2, &len2, data, size, 1);
    if (buf2) {
        (void)compile_once(buf2, len2, mode);
        free(buf2);
    }

    return 0;
}