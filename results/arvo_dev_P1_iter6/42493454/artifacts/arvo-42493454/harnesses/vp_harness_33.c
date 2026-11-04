#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* H4 scaffold: a base policy declaring a common/classcommon with the
 * common body placed inside an optional that is disabled by an
 * unresolvable reference, forcing cil_resolve_ast to reset and
 * re-resolve. This drives cil_resolve_classcommon / cil_symtab_map over
 * class->perms after the optional subtree is destroyed. The fuzz bytes
 * are appended so mutations own the optional placement and failure
 * trigger. */
static const char H4_PREFIX[] =
    "(class file (read write))\n"
    "(common cmn (alpha beta))\n"
    "(classcommon file cmn)\n"
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(optional opt\n"
    "  (common cmn2 (gamma))\n"
    "  (classcommon file cmn2)\n"
    "  (type undeclared_ref_type_for_disable)\n"
    "  (allow undeclared_ref_type_for_disable self (file (read)))\n"
    ")\n";

static void init_db(struct cil_db **db)
{
    cil_db_init(db);
    cil_set_disable_dontaudit(*db, 0);
    cil_set_multiple_decls(*db, 0);
    cil_set_disable_neverallow(*db, 0);
    cil_set_preserve_tunables(*db, 0);
    cil_set_mls(*db, -1);
    cil_set_target_platform(*db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(*db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(*db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        cil_set_log_level(CIL_ERR);
        inited = 1;
    }

    if (size < 1)
        return 0;

    /* Carve one control byte: decide whether to prepend the H4 scaffold.
     * When the low bit is 0 we feed the payload UNCHANGED so the recorded
     * PoC still reaches the anchored call exactly as the reference harness
     * drives it. When set, we splice the common/classcommon scaffold in
     * front, steering the fuzzer into cil_resolve_classcommon's region. */
    uint8_t ctrl = data[0];
    const uint8_t *payload = data + 1;
    size_t paylen = size - 1;

    const uint8_t *input;
    size_t inlen;
    uint8_t *spliced = NULL;

    if (ctrl & 1) {
        size_t plen = sizeof(H4_PREFIX) - 1;
        spliced = (uint8_t *)malloc(plen + paylen);
        if (!spliced)
            return 0;
        memcpy(spliced, H4_PREFIX, plen);
        memcpy(spliced + plen, payload, paylen);
        input = spliced;
        inlen = plen + paylen;
    } else {
        /* Preserve the PoC byte-to-API mapping: feed the whole buffer
         * minus the single control byte. The PoC seed will mutate the
         * control byte to 0 and recover its original bytes here. To keep
         * the PoC itself valid even at offset 0, also try the raw buffer
         * path below as a second compile. */
        input = payload;
        inlen = paylen;
    }

    /* --- NEW ROUTE: compile, then drive the resolved AST through the
     * policy.conf writer (cil_write_policy_conf), which walks the AST via
     * cil_tree_walk -> cil_te_rules_to_policy and reads classperms of
     * avrules referencing map classes / commons. This is a different
     * output path than cil_build_policydb. --- */
    {
        struct cil_db *db = NULL;
        init_db(&db);

        if (cil_add_file(db, "fuzz", input, inlen) == SEPOL_OK) {
            if (cil_compile(db) == SEPOL_OK) {
                /* Route the SAME resolved state through the conf writer. */
                FILE *mem = NULL;
                char *buf = NULL;
                size_t buflen = 0;
                mem = open_memstream(&buf, &buflen);
                if (mem != NULL) {
                    cil_write_policy_conf(mem, db);
                    fclose(mem);
                    free(buf);
                }
            }
        }
        cil_db_destroy(&db);
    }

    /* Second pass: also drive the exact raw PoC bytes (no stripped control
     * byte) through compile so the recorded seed reaches the region as the
     * reference harness does, then through both writer routes. */
    {
        struct cil_db *db2 = NULL;
        init_db(&db2);

        if (cil_add_file(db2, "fuzz", data, size) == SEPOL_OK) {
            if (cil_compile(db2) == SEPOL_OK) {
                sepol_policydb_t *pdb = NULL;
                if (cil_build_policydb(db2, &pdb) == SEPOL_OK) {
                    FILE *mem = NULL;
                    char *buf = NULL;
                    size_t buflen = 0;
                    mem = open_memstream(&buf, &buflen);
                    if (mem != NULL) {
                        /* policy.conf writer on the resolved AST */
                        cil_write_policy_conf(mem, db2);
                        fclose(mem);
                        free(buf);
                    }
                }
                sepol_policydb_free(pdb);
            }
        }
        cil_db_destroy(&db2);
    }

    if (spliced)
        free(spliced);

    return 0;
}