#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Scaffold that establishes a map class + map perm plus two conflicting
 * (classmapping ...) statements for the SAME map perm. The intent is to
 * drive cil_destroy_classmapping (H4 free site) during build/resolve of an
 * erroneous/duplicate classmapping while a derived classperms list is still
 * linked into the map perm that the pre_verify walk later visits. */
static const char g_scaffold[] =
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(class CLS (perm))\n"
    "(classorder (CLS))\n"
    "(map_class MAP (MPERM))\n"
    "(classmapping MAP MPERM (CLS (perm)))\n"
    "(classmapping MAP MPERM (CLS (perm)))\n";

static struct cil_db *build_db(void)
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
    return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        cil_set_log_level(CIL_ERR);
        inited = 1;
    }

    /* ---- PASS 1: anchor. Feed the PoC bytes EXACTLY as the reference
     * harness does so the recorded PoC still reaches __cil_verify_classperms
     * via cil_compile -> cil_post_process -> cil_pre_verify. ---- */
    {
        struct cil_db *db = build_db();
        if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK) {
            if (cil_compile(db) == SEPOL_OK) {
                sepol_policydb_t *pdb = NULL;
                if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
                    (void)sepol_policydb_optimize(pdb);
                }
                sepol_policydb_free(pdb);
            }
        }
        cil_db_destroy(&db);
    }

    /* ---- PASS 2: NEW ROUTE for H4 (cil_destroy_classmapping).
     * Splice a fixed scaffold with two conflicting classmappings for the
     * same map perm in front of the fuzz payload. The fuzzer mutations of
     * the payload (and of the splice point we carve below) vary which
     * mapping/perm is duplicated or invalid, driving early classmapping
     * teardown while the derived classperms stays linked into MAP's perm
     * symtab, which the subsequent cil_pre_verify walk visits.
     *
     * We also call cil_write_policy_conf on the compiled variant db -- a
     * public entry point not exercised on this compile path -- to open a
     * different route out of the compiled AST region. ---- */
    {
        /* carve a split offset from the first byte so libFuzzer can steer
         * how much of the payload is appended after the scaffold. */
        size_t off = 0;
        if (size > 0) {
            off = (size_t)data[0] % (size + 1);
        }
        const uint8_t *payload = data + off;
        size_t plen = size - off;

        size_t scl = sizeof(g_scaffold) - 1;
        size_t total = scl + plen;
        uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
        if (buf) {
            memcpy(buf, g_scaffold, scl);
            if (plen) {
                memcpy(buf + scl, payload, plen);
            }

            struct cil_db *db = build_db();
            if (cil_add_file(db, "variant", buf, total) == SEPOL_OK) {
                if (cil_compile(db) == SEPOL_OK) {
                    /* New route: emit policy.conf text form from the
                     * compiled AST. This walks the same post-compile
                     * structures (classes, map classes, classmappings)
                     * through cil_write_policy_conf, a path not taken by
                     * the reference harness's build_policydb/optimize/write
                     * sequence. */
                    FILE *dn = fopen("/dev/null", "w");
                    if (dn) {
                        (void)cil_write_policy_conf(dn, db);
                        fclose(dn);
                    }

                    /* Also exercise the binary path for coverage parity. */
                    sepol_policydb_t *pdb = NULL;
                    if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
                        (void)sepol_policydb_optimize(pdb);
                    }
                    sepol_policydb_free(pdb);
                }
            }
            cil_db_destroy(&db);
            free(buf);
        }
    }

    return 0;
}