#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H8: cil_fill_classperms — construction-side mirror of the classperms
 * lifetime bug.
 *
 * Route differs from the accepted set in two ways:
 *   1. New public entry point: cil_write_policy_conf is driven over the
 *      compiled db (instead of cil_build_policydb / sepol_policydb_write),
 *      so the walk enters the region through cil_te_rules_to_policy /
 *      cil_policy.c rather than cil_binary.c.
 *   2. The harness synthesises a CIL container that forces classperms
 *      construction (cil_fill_classperms) with fuzzer-owned class/perm
 *      list bytes, so malformed / truncated classperms syntax exercises
 *      the error-cleanup branch of cil_fill_classperms while a map class /
 *      classmapping holds a reference.
 *
 * The fuzzer owns the class/perm list bytes: we splice (data,size) into
 * the classperms-bearing fields rather than clamping them to valid names,
 * so the error branch (cil_fill_perms failing -> cil_destroy_classperms)
 * and the subsequent lifetime assumptions are both reachable.
 */

/* Fixed scaffold that establishes the right CIL dialect so the fuzzer
 * starts inside the classperms construction path. The fuzz bytes are
 * spliced into the class/perm list region of a classpermissionset and a
 * classmapping, both of which route through cil_fill_classperms. */
static const char PREFIX[] =
    "(class CKLASS (p1 p2 p3))\n"
    "(classorder (CKLASS))\n"
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(type TT)\n"
    "(classmap MAP (mperm))\n"
    "(classmapping MAP mperm (CKLASS (";

static const char MIDDLE[] =
    ")))\n"
    "(classpermission CPERM)\n"
    "(classpermissionset CPERM (CKLASS (";

static const char SUFFIX[] =
    ")))\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct cil_db *db = NULL;
    char *out = NULL;
    size_t out_len = 0;

    if (size == 0)
        return 0;
    /* keep per-input work bounded */
    if (size > 1u << 20)
        return 0;

    /* Carve: the whole fuzz payload is the class/perm list bytes that we
     * drop into the classperms fields of both a classmapping and a
     * classpermissionset. Give libFuzzer the full range of those bytes. */
    size_t prefix_len = sizeof(PREFIX) - 1;
    size_t middle_len = sizeof(MIDDLE) - 1;
    size_t suffix_len = sizeof(SUFFIX) - 1;

    /* The payload is used twice (map classmapping + classpermissionset). */
    size_t total = prefix_len + size + middle_len + size + suffix_len;
    char *buf = (char *)malloc(total + 1);
    if (!buf)
        return 0;

    char *p = buf;
    memcpy(p, PREFIX, prefix_len);        p += prefix_len;
    memcpy(p, data, size);                p += size;
    memcpy(p, MIDDLE, middle_len);        p += middle_len;
    memcpy(p, data, size);                p += size;
    memcpy(p, SUFFIX, suffix_len);        p += suffix_len;
    *p = '\0';

    cil_set_log_level(CIL_ERR);

    cil_db_init(&db);
    /* Use a different option set than the accepted harnesses:
     * enable multiple_decls so re-declared classmapping / classpermission
     * objects take the duplicate / re-declare path (part of the controlled
     * conditions in the root-cause statement). */
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 1);
    cil_set_disable_neverallow(db, 1);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, 0);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, "fuzz", (const uint8_t *)buf, total) != SEPOL_OK)
        goto exit;

    /* cil_compile drives build_ast (cil_fill_classperms), resolve, and
     * cil_pre_verify (__cil_verify_classperms over map perms). */
    if (cil_compile(db) != SEPOL_OK)
        goto exit;

    /* NEW ROUTE: emit the policy.conf text form. This drives the AST walk
     * through cil_write_policy_conf -> cil_te_rules_to_policy, a region
     * entry point no accepted harness exercises, re-reading the classperms
     * structures built/destroyed above. */
    {
        FILE *memf = open_memstream(&out, &out_len);
        if (memf) {
            cil_write_policy_conf(memf, db);
            fclose(memf);
            free(out);
            out = NULL;
        }
    }

exit:
    cil_db_destroy(&db);
    free(buf);
    return 0;
}