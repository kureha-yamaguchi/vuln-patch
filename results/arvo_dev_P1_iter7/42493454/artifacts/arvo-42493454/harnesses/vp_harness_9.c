#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H7: cil_copy_classperms route.
 *
 * Root cause: the pre-verify/evaluate/copy machinery assumes a map class
 * permission's classperms list (and the classpermission objects it references)
 * are still live when walked. A classmapping whose anonymous classperms_set was
 * already destroyed leaves a dangling pointer the verifier / copier reads.
 *
 * This harness drives the SAME fuzz bytes through cil_compile (same bytes->API
 * mapping as the reference harness), but shapes the input so that
 * cil_copy_ast runs over macros/blockinherit that reference classpermission
 * objects. cil_copy_ast -> cil_copy_classperms copies orig->class_str and
 * perm_strs from a cil_classperms that may have been reset/freed in another
 * instantiation.  Each macro expansion and block inheritance forces a
 * fresh copy pass, so re-declared / duplicate classperms get re-copied and
 * re-verified under the same lifetime assumption.
 *
 * We wrap the fuzz-provided body inside a macro/blockinherit scaffold and
 * splice the fuzz bytes into the macro body + call-argument fields so the
 * fuzzer starts inside the copy dialect instead of having to discover it.
 */

/* Header scaffold that forces the copy phase to run over classperms. The
 * fuzzer owns the macro body and the call arguments, which is where the
 * classpermission / classmapping / map class declarations live. */
static const char PRELUDE[] =
    "(class CLASS (PERM))\n"
    "(classorder (CLASS))\n"
    "(classpermission CP)\n"
    "(classpermissionset CP ((CLASS (PERM))))\n"
    "(classmap CMAP (CPERM))\n"
    "(classmapping CMAP CPERM (CLASS (PERM)))\n";

/* Macro that takes a classpermission argument and uses it; instantiated
 * multiple times via (call ...) so cil_copy_classperms copies the same
 * orig classperms repeatedly. */
static const char MACRO_OPEN[] =
    "(macro m ((classpermission arg))\n";
static const char MACRO_CLOSE[] =
    ")\n";

/* Two calls -> two copy instantiations referencing CP. */
static const char CALLS[] =
    "(call m (CP))\n"
    "(call m (CP))\n"
    "(block b\n"
    "  (blockinherit bi)\n"
    ")\n";

static void run_one(const char *name, const uint8_t *buf, size_t len)
{
    struct cil_db *db = NULL;

    cil_set_log_level(CIL_ERR);

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 1);      /* allow re-declarations -> duplicate/free path */
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (cil_add_file(db, (char *)name, buf, len) != SEPOL_OK) {
        cil_db_destroy(&db);
        return;
    }

    /* cil_compile runs build_ast, resolve_ast (which drives cil_copy_ast for
     * macro/blockinherit instantiation, reaching cil_copy_classperms), and
     * cil_post_process (reaching __cil_verify_classperms via the map class
     * pre-verify walk). */
    (void)cil_compile(db);

    cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Build the scaffolded policy: PRELUDE + (macro m (...) <fuzz body>)
     * + calls.  The fuzz bytes become the macro body, where arbitrary
     * classmapping / map class / classpermission declarations can appear
     * and get copied/verified. */
    size_t total = sizeof(PRELUDE) - 1 +
                   sizeof(MACRO_OPEN) - 1 +
                   size +
                   sizeof(MACRO_CLOSE) - 1 +
                   sizeof(CALLS) - 1 + 1;

    char *buf = (char *)malloc(total);
    if (!buf)
        return 0;

    size_t off = 0;
    memcpy(buf + off, PRELUDE, sizeof(PRELUDE) - 1);
    off += sizeof(PRELUDE) - 1;
    memcpy(buf + off, MACRO_OPEN, sizeof(MACRO_OPEN) - 1);
    off += sizeof(MACRO_OPEN) - 1;
    if (size) {
        memcpy(buf + off, data, size);
        off += size;
    }
    memcpy(buf + off, MACRO_CLOSE, sizeof(MACRO_CLOSE) - 1);
    off += sizeof(MACRO_CLOSE) - 1;
    memcpy(buf + off, CALLS, sizeof(CALLS) - 1);
    off += sizeof(CALLS) - 1;
    buf[off] = '\0';

    run_one("fuzz-copy", (const uint8_t *)buf, off);

    free(buf);

    /* Also run the raw fuzz bytes directly so the recorded PoC (which is a
     * full standalone policy) still exercises the anchored map-class
     * verification path on its own, not only wrapped in the macro scaffold. */
    run_one("fuzz-raw", data, size);

    return 0;
}