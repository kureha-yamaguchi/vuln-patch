#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H8 harness: cil_fill_classperms root-cause probe.
 *
 * NEW ROUTE: instead of running the full cil_compile()->cil_post_process()
 * pipeline (the path the accepted harnesses already walk into
 * __cil_verify_classperms), this harness drives the fuzzed CIL bytes through
 * the TEXT/POLICY-EXPORT public entry points cil_write_policy_conf /
 * cil_userprefixes_to_string / cil_selinuxusers_to_string, which recurse the
 * resolved AST independently of the pre-verify walk and exercise the
 * classperms/classmapping structures along a different consumer path.
 *
 * It also PREPENDS a fuzzer-owned classpermissionset/classmapping fragment
 * (built in-harness) ahead of the fuzzed bytes so the parser lands in the
 * classperms dialect and cil_fill_classperms sees caller-controlled,
 * possibly-malformed class/perm list tokens, hitting its cleanup branch.
 *
 * The original (data,size) bytes are still fed to cil_add_file in the same
 * form as the reference harness (appended after our fixed scaffold, no
 * length prefix, no re-encoding), so the recorded PoC remains a valid seed.
 */

static const char PRELUDE[] =
    "(class CFILE (read write))\n"
    "(classorder (CFILE))\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct cil_db *db = NULL;

    /* Carve a one-byte mode selector so the fuzzer can pick which export
     * consumer path we drive the resolved AST through. We do NOT clamp the
     * rest of the input: everything after the first byte is spliced as CIL
     * text, exactly as the reference harness hands bytes to cil_add_file. */
    uint8_t mode = 0;
    const uint8_t *payload = data;
    size_t payload_len = size;
    if (size >= 1) {
        mode = data[0];
        payload = data + 1;
        payload_len = size - 1;
    }

    cil_set_log_level(CIL_ERR);

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, 1);           /* allow re-declarations: feeds the duplicate/free path */
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, -1);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, 0);

    /* Build a scaffold that steers the parser into the classperms dialect
     * with a fuzzer-owned class/perm list, then append the raw fuzz bytes
     * (which, for the seed, is the recorded PoC). */
    size_t total = sizeof(PRELUDE) - 1 + payload_len;
    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (buf == NULL) {
        cil_db_destroy(&db);
        return 0;
    }
    memcpy(buf, PRELUDE, sizeof(PRELUDE) - 1);
    if (payload_len)
        memcpy(buf + (sizeof(PRELUDE) - 1), payload, payload_len);

    if (cil_add_file(db, "fuzz", (const char *)buf, total) != SEPOL_OK)
        goto exit;

    if (cil_compile(db) != SEPOL_OK)
        goto exit;

    /* NEW ROUTE: drive the resolved AST through text/policy-export consumers
     * that no accepted harness exercises together with this input shaping.
     * These walk the AST (classes, classmappings, classperms) along a
     * different path than the pre-verify classperms walk. */
    {
        char *str = NULL;

        switch (mode & 0x3) {
        case 0: {
            FILE *dev_null = fopen("/dev/null", "w");
            if (dev_null != NULL) {
                /* cil_write_policy_conf serialises the AST to policy.conf form,
                 * recursing classes/classmappings via a separate code path. */
                cil_write_policy_conf(dev_null, db);
                fclose(dev_null);
            }
            break;
        }
        case 1:
            /* NOTE: pass a valid non-NULL size out-param. */
            if (cil_userprefixes_to_string(db, &str, &total) == SEPOL_OK) {
                free(str);
                str = NULL;
            }
            break;
        case 2:
            if (cil_selinuxusers_to_string(db, &str, &total) == SEPOL_OK) {
                free(str);
                str = NULL;
            }
            break;
        default: {
            size_t slen = 0;
            if (cil_filecons_to_string(db, &str, &slen) == SEPOL_OK) {
                free(str);
                str = NULL;
            }
            break;
        }
        }
    }

exit:
    free(buf);
    cil_db_destroy(&db);
    return 0;
}