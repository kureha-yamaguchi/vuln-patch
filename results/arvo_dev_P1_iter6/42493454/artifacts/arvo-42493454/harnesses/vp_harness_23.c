#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3: __evaluate_map_class
 *
 * The root cause: a map-class permission's `classperms` list is filled with
 * items owned by a `classmapping` node. When an `optional` holding that
 * `classmapping` is disabled, the subtree is destroyed but the map perm's
 * `classperms` is left dangling. Later passes that walk that list read freed
 * memory.
 *
 * The already-accepted route reaches the dangling list through cil_pre_verify
 * (__cil_verify_classperms). This harness instead opens a DIFFERENT public
 * route: cil_write_policy_conf, which walks the resolved AST independently of
 * the compile/pre-verify path. We first build and compile the policy, then,
 * before/around the known crash site, drive the SAME parsed state through the
 * policy.conf writer (a public entry point none of the accepted harnesses use
 * here as a primary route) so that on a fixed build the fuzzer explores the
 * cil_policy.c AST walk (cil_te_rules_to_policy etc.) from the same bytes.
 *
 * cil_write_policy_conf prototype (from sepol/cil/cil.h):
 *     void cil_write_policy_conf(FILE *out, struct cil_db *db);
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	FILE *sink = NULL;

	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/*
	 * Keep the reference harness's byte-to-API mapping EXACTLY: the PoC
	 * bytes go straight to cil_add_file as the file content, no prefix,
	 * no re-encoding.
	 */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/*
	 * NEW ROUTE: emit the resolved AST as policy.conf. This walks the AST
	 * through cil_policy.c (cil_te_rules_to_policy, cil_tree_walk over the
	 * resolved tree) rather than through the pre_verify path. If a map
	 * class or classpermission still references a freed classperms list
	 * after a disabled optional, this independent walk reads it here.
	 *
	 * cil_write_policy_conf returns void and takes (FILE *, struct cil_db *).
	 */
	sink = fopen("/dev/null", "w");
	if (sink != NULL) {
		cil_write_policy_conf(sink, db);
		fclose(sink);
		sink = NULL;
	}

exit:
	if (sink != NULL)
		fclose(sink);
	cil_db_destroy(&db);
	return 0;
}