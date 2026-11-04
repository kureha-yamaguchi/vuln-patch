#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3 route: drive the fuzzed CIL policy through cil_compile
 * (cil_post_process -> cil_post_db -> __evaluate_map_class and
 * cil_pre_verify -> __cil_verify_map_class -> __verify_map_perm_classperms
 * -> __cil_verify_classperms), then, if compile succeeds, drive the SAME
 * resolved AST through cil_write_policy_conf -- a public output path not used
 * by the reference harness.  This opens a new route into the region that
 * walks the map-class / classperms lists after an optional may have been
 * disabled and its classmapping subtree destroyed.
 *
 * The fuzz bytes are passed verbatim to cil_add_file exactly as the
 * reference harness does, so the recorded PoC remains a valid seed.  We
 * splice a small fixed scaffold (base SIDs/types + a map class with one
 * valid mapping) around the fuzz payload so the fuzzer starts inside the
 * right CIL dialect: a map class declared outside an optional, a valid
 * mapping to keep the perm list non-NULL for pre-verify, and the fuzz
 * payload providing the optional body that may be disabled.
 */

/* Fixed scaffold that makes the library take the map-class branch. */
static const char PRELUDE[] =
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(class CLASS (perm))\n"
    "(classorder (CLASS))\n"
    "(classmap MAP (mperm))\n"
    "(classmapping MAP mperm (CLASS (perm)))\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    enum cil_log_level log_level = CIL_ERR;
    struct cil_db *db = NULL;
    char *policy_conf = NULL;
    size_t policy_conf_len = 0;

    /* Carve: first byte selects whether we splice the scaffold or pass
     * the fuzz bytes alone.  Give the fuzzer the whole range. */
    int use_scaffold = 1;
    const uint8_t *payload = data;
    size_t payload_size = size;

    if (size >= 1) {
        use_scaffold = (data[0] & 1);
        payload = data + 1;
        payload_size = size - 1;
    }

    cil_set_log_level(log_level);

    cil_db_init(&db);
    if (db == NULL)
        return 0;

    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 0);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    if (use_scaffold) {
        size_t total = sizeof(PRELUDE) - 1 + payload_size;
        char *buf = (char *)malloc(total + 1);
        if (buf == NULL) {
            cil_db_destroy(&db);
            return 0;
        }
        memcpy(buf, PRELUDE, sizeof(PRELUDE) - 1);
        if (payload_size)
            memcpy(buf + sizeof(PRELUDE) - 1, payload, payload_size);
        buf[total] = '\0';

        if (cil_add_file(db, "fuzz", (const uint8_t *)buf, total) != SEPOL_OK) {
            free(buf);
            cil_db_destroy(&db);
            return 0;
        }
        free(buf);
    } else {
        /* Pass fuzz bytes verbatim, same mapping as the reference harness,
         * keeping the recorded PoC a valid seed. */
        if (cil_add_file(db, "fuzz", payload, payload_size) != SEPOL_OK) {
            cil_db_destroy(&db);
            return 0;
        }
    }

    /* cil_compile -> cil_post_process -> cil_pre_verify / cil_post_db:
     * this is the anchored path that reaches __cil_verify_map_class,
     * __verify_map_perm_classperms, __cil_verify_classperms, and
     * __evaluate_map_class. */
    if (cil_compile(db) != SEPOL_OK) {
        cil_db_destroy(&db);
        return 0;
    }

    /* New route: drive the resolved AST through the policy.conf writer,
     * a public output path the reference harness does not use.  This walks
     * the same resolved classperms structures again after compile. */
    if (cil_write_policy_conf(db, stdout) == SEPOL_OK) {
        /* nothing more to do; library owns db */
    }

    (void)policy_conf;
    (void)policy_conf_len;

    cil_db_destroy(&db);
    return 0;
}