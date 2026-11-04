#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4: __evaluate_map_class (cil_post_db, run from cil_post_process after
 * cil_pre_verify). The root cause is that map-class perm symtab entries hold a
 * dangling classperms pointer into a classperms_set freed by
 * cil_destroy_classmapping when overlapping/duplicate classmapping /
 * classpermission declarations are destroyed during AST build/resolution.
 *
 * __evaluate_map_class walks mc->perms via cil_symtab_map and evaluates each
 * perm's classperms expression -- the exact same ownership assumption the
 * pre-verify path makes, but reached through cil_post_db rather than
 * cil_pre_verify.
 *
 * The reference harness already drives cil_compile once (which reaches the
 * pre-verify crash first). To open a NEW route we re-drive the same bytes
 * through cil_compile a second time on a fresh db with a DIFFERENT option set
 * (multiple_decls toggled), which changes how overlapping classmapping /
 * classpermission declarations are merged and destroyed, and thus how/whether
 * the post-db evaluation path is reached and what it dereferences.
 *
 * The controlling field (multiple_decls) is carved directly from the fuzz
 * bytes and NOT clamped, so libFuzzer gets the full range of that decision.
 */

static int run_once(const uint8_t *data, size_t size,
                    int multiple_decls, int mls, int attrs_expand)
{
    struct cil_db *db = NULL;
    sepol_policydb_t *pdb = NULL;
    int rc = -1;

    cil_db_init(&db);
    cil_set_disable_dontaudit(db, 0);
    cil_set_multiple_decls(db, multiple_decls);
    cil_set_disable_neverallow(db, 0);
    cil_set_preserve_tunables(db, 0);
    cil_set_mls(db, mls);
    cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
    cil_set_policy_version(db, POLICYDB_VERSION_MAX);
    cil_set_attrs_expand_generated(db, attrs_expand);

    if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
        goto exit;

    /* cil_compile -> cil_post_process -> cil_pre_verify (PoC site) and, if that
     * passes, cil_post_db -> __evaluate_map_class -> cil_symtab_map (H4). */
    if (cil_compile(db) != SEPOL_OK)
        goto exit;

    if (cil_build_policydb(db, &pdb) != SEPOL_OK)
        goto exit;

    rc = 0;

exit:
    cil_db_destroy(&db);
    sepol_policydb_free(pdb);
    return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cil_set_log_level(CIL_ERR);

    if (size < 1)
        return 0;

    /* Carve the controlling decisions directly from the fuzz bytes.
     * These steer how overlapping classmapping / classpermission declarations
     * are merged and destroyed (the root-cause condition for H4) and how the
     * post-db evaluation walks map-class perms. Do not clamp. */
    uint8_t ctrl = data[0];
    int multiple_decls = (ctrl & 0x01);
    int attrs_expand   = (ctrl & 0x02) ? 1 : 0;
    int mls            = (ctrl & 0x04) ? 1 : -1;

    /* Pass the payload the same way the reference harness does: the raw bytes,
     * no length prefix, no re-encoding. We keep the leading control byte in the
     * payload too so the recorded PoC remains a valid seed for the parser. */
    const uint8_t *payload = data;
    size_t payload_size = size;

    /* First route: the option set shaped like the reference harness. This is
     * the anchor -- it reaches the pre-verify site on the vulnerable build. */
    run_once(payload, payload_size, /*multiple_decls*/0, /*mls*/-1,
             /*attrs_expand*/0);

    /* Second route: re-drive the same parsed state through cil_compile again on
     * a FRESH db with the fuzz-controlled option set. Toggling multiple_decls
     * changes how duplicate/overlapping classmapping declarations are merged
     * and which classperms_set lists get destroyed, exercising the post-db
     * __evaluate_map_class consumer of those (possibly stale) classperms along
     * a path the pre-verify-only harness does not take. On a build where the
     * pre-verify symptom is suppressed, this whole path executes and the fuzzer
     * explores the post-db evaluation of map-class perms. */
    run_once(payload, payload_size, multiple_decls, mls, attrs_expand);

    return 0;
}