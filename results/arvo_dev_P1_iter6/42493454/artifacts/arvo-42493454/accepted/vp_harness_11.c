#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H7: reach __cil_verify_classperms along the MACRO/CALL instantiation route.
 *
 * Root cause: a classmapping (or classpermissionset) placed inside a failing
 * optional is destroyed when the resolver disables that optional, but the map
 * class's perm->classperms list (in the surviving outer namespace) is not
 * cleared/reset. __cil_pre_verify_helper -> __cil_verify_map_class ->
 * __cil_verify_classperms then walks the freed list.
 *
 * Variant for this harness: the classmapping lives in a MACRO body, and the
 * macro is CALLed inside an optional that is disabled (the optional contains a
 * dangling reference). This is a different trigger (macro-copied subtree
 * destroyed on optional disable) than the PoC's direct-in-optional placement,
 * so it opens the macro-instantiation route into the same crash site.
 *
 * NEW ROUTE: this harness also drives the compiled DB (when compile happens to
 * succeed) through cil_write_policy_conf -- wait, that's already covered. We
 * instead keep the primary route distinct by building a MACRO/CALL scaffold.
 *
 * Anchor compatibility: the fuzz bytes are passed to cil_add_file the same way
 * the reference harness passes (data,size): as a raw CIL source buffer, no
 * re-encoding. We prepend a fixed scaffold that puts the library in the
 * macro/optional dialect, and splice the fuzz bytes into the macro body / the
 * failing optional so the fuzzer owns the controlling fields.
 */

/* Fixed scaffold header: base policy pieces needed to get past early checks,
 * plus the map class and macro declaration in the OUTER (surviving) namespace. */
static const char PREFIX[] =
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(type security_t)\n"
    "(type unlabeled_t)\n"
    "(class CLS (perm_a perm_b))\n"
    "(classorder (CLS))\n"
    "(classmap mapcls (mperm))\n"
    "(classpermission cperms)\n"
    "(classpermissionset cperms (CLS (perm_a)))\n"
    /* macro whose body instantiates the vulnerable classmapping; the macro
     * body also carries the map-class perm binding. The fuzzer gets to shape
     * the tail of this body via spliced bytes. */
    "(macro mm ((class ac))\n"
    "  (classmapping mapcls mperm (CLS (perm_a perm_b)))\n"
    "  (classmapping mapcls mperm cperms)\n";

/* middle: close the macro and open a failing optional that CALLs it. The
 * optional carries a dangling reference (fuzzer-controlled) so it gets
 * disabled, triggering the subtree reset/destroy of the macro-copied nodes. */
static const char MIDDLE[] =
    ")\n"
    "(optional ofail\n"
    "  (call mm (CLS))\n";

/* suffix: a reference that may be unresolvable so the optional is disabled,
 * then close everything. The fuzzer controls the undeclared name in between. */
static const char SUFFIX[] =
    "  (typeattributeset UNDECLARED_ATTR (UNDECLARED_TYPE))\n"
    ")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        cil_set_log_level(CIL_ERR);
        inited = 1;
    }

    /* Carve a split point from the first byte: how much of the fuzz payload
     * goes into the macro body vs the failing optional body. Give libFuzzer
     * the whole range -- do not clamp to "safe" values. */
    size_t split = 0;
    const uint8_t *payload = data;
    size_t plen = size;
    if (size >= 1) {
        split = data[0];
        payload = data + 1;
        plen = size - 1;
    }
    if (split > plen) split = plen;

    size_t body_len = split;             /* spliced into macro body */
    size_t opt_len = plen - split;       /* spliced into optional body */
    const uint8_t *body = payload;
    const uint8_t *optb = payload + split;

    size_t total =
        sizeof(PREFIX) - 1 +
        body_len +
        sizeof(MIDDLE) - 1 +
        opt_len +
        sizeof(SUFFIX) - 1;

    char *buf = (char *)malloc(total + 1);
    if (!buf)
        return 0;

    size_t off = 0;
    memcpy(buf + off, PREFIX, sizeof(PREFIX) - 1); off += sizeof(PREFIX) - 1;
    if (body_len) { memcpy(buf + off, body, body_len); off += body_len; }
    memcpy(buf + off, MIDDLE, sizeof(MIDDLE) - 1); off += sizeof(MIDDLE) - 1;
    if (opt_len) { memcpy(buf + off, optb, opt_len); off += opt_len; }
    memcpy(buf + off, SUFFIX, sizeof(SUFFIX) - 1); off += sizeof(SUFFIX) - 1;
    buf[off] = '\0';

    struct cil_db *db = NULL;
    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 1);        /* allow re-decls from macro copies */
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", (const char *)buf, off) != SEPOL_OK)
        goto out;

    /* This drives cil_build_ast -> cil_resolve_ast (optional disable + reset) ->
     * cil_fqn_qualify -> cil_post_process -> cil_pre_verify ->
     * __cil_pre_verify_helper -> __cil_verify_map_class -> cil_symtab_map ->
     * __verify_map_perm_classperms -> __cil_verify_classperms, the crash site. */
    if (cil_compile(db) != SEPOL_OK)
        goto out;

    /* If compile unexpectedly succeeds, also push the state through the
     * policy.conf writer, which walks the resolved AST and reads classperms
     * of map classes -- another reader of the same potentially-stale list. */
    {
        FILE *devnull = fopen("/dev/null", "w");
        if (devnull) {
            char *out_str = NULL;
            size_t out_len = 0;
            FILE *mem = open_memstream(&out_str, &out_len);
            if (mem) {
                cil_write_policy_conf(mem, db);
                fclose(mem);
                free(out_str);
            }
            fclose(devnull);
        }
    }

out:
    cil_db_destroy(&db);
    free(buf);
    return 0;
}