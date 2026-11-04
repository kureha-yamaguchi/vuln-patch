#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* A PoC-shaped prefix that declares a map class and a classpermission, with a
 * classmapping / classpermissionset placed inside an optional that references
 * an undeclared type. When the resolver disables the optional the subtree is
 * destroyed; cil_db_destroy's cil_symtab_destroy walks the map-perm symtab and
 * destroys the (possibly dangling) classperms list -> H5 teardown route. */
static const char g_prefix[] =
    "(class CKEY (read write))\n"
    "(classorder (CKEY))\n"
    "(classmap mapc (mperm))\n"
    "(classpermission cpname)\n"
    "(optional o1\n"
    "  (classmapping mapc mperm ((CKEY (read write))))\n"
    "  (classpermissionset cpname (CKEY (read)))\n"
    "  (type undeclared_ref_t)\n"
    "  (roletype undeclared_role_q undeclared_ref_t)\n"
    ")\n";

static struct cil_db *build_and_compile(const uint8_t *data, size_t size,
                                        int *compiled_ok)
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

    /* Compose: fixed dialect prefix (makes the library take the map-class /
     * classpermission branch) + the fuzzed bytes spliced in as the payload,
     * same bytes-to-API mapping as the reference harness (raw, no re-encode). */
    size_t plen = sizeof(g_prefix) - 1;
    size_t total = plen + size;
    char *buf = (char *)malloc(total + 1);
    if (buf == NULL) {
        cil_db_destroy(&db);
        *compiled_ok = -1;
        return NULL;
    }
    memcpy(buf, g_prefix, plen);
    if (size)
        memcpy(buf + plen, data, size);
    buf[total] = '\0';

    if (cil_add_file(db, "fuzz", (const uint8_t *)buf, total) != SEPOL_OK) {
        free(buf);
        *compiled_ok = -1;    /* parse/add failed */
        return db;
    }
    free(buf);

    int rc = cil_compile(db);
    *compiled_ok = (rc == SEPOL_OK) ? 1 : 0;
    return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized = 0;
    if (!initialized) {
        cil_set_log_level(CIL_ERR);
        initialized = 1;
    }

    if (size > (1u << 20))
        return 0;

    /* Pass 1: compile (may fail early, before verify touches the classperms
     * list, or at resolve where the optional is disabled). Then exercise the
     * H5 teardown route via cil_db_destroy -> cil_symtab_destroy on the
     * map-class perms symtab. */
    int ok1 = -2;
    struct cil_db *db1 = build_and_compile(data, size, &ok1);

    /* If compile succeeded, also drive the binary build path so a stale list
     * is read by cil_build_policydb before teardown (sibling read path). */
    sepol_policydb_t *pdb = NULL;
    if (db1 != NULL && ok1 == 1) {
        if (cil_build_policydb(db1, &pdb) != SEPOL_OK) {
            sepol_policydb_free(pdb);
            pdb = NULL;
        }
    }

    sepol_policydb_free(pdb);
    pdb = NULL;

    /* Teardown route under test: destroys the map-perm symtab, whose per-perm
     * classperms list may still point at freed classmapping-owned items. */
    cil_db_destroy(&db1);

    /* Metamorphic / determinism oracle: an independent compile of the exact
     * same input must reach the same success/failure verdict. A divergence
     * (one run SEPOL_OK, the other not) with identical bytes indicates state
     * surviving across the destroy path or a stale-pointer-dependent outcome,
     * which no sanitizer flags on its own. */
    int ok2 = -2;
    struct cil_db *db2 = build_and_compile(data, size, &ok2);
    cil_db_destroy(&db2);

    if (ok1 >= 0 && ok2 >= 0 && ok1 != ok2) {
        fprintf(stderr,
                "[oracle:cil_compile-determinism] identical input compiled "
                "to different verdicts: run1=%d run2=%d\n", ok1, ok2);
        abort();
    }

    return 0;
}