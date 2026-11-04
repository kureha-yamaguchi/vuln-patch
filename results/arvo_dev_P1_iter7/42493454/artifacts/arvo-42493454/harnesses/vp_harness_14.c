#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H8 route: drive the recorded PoC bytes through cil_build_ast / cil_resolve_ast
 * (via cil_compile) exactly as the reference harness does, so the PoC's
 * classmapping / classperms parse path through cil_fill_classperms is exercised,
 * but then take a DIFFERENT public exit that no accepted harness uses as its
 * primary route: cil_write_policy_conf, which walks the same resolved AST
 * (cil_tree_walk -> cil_te_rules_to_policy -> ... ) over the same classperms
 * structures. This opens the cil_policy.c route into the region rather than
 * the cil_post_process / cil_build_policydb route.
 *
 * To keep the PoC's byte-to-API mapping intact, the whole (data,size) buffer is
 * handed to cil_add_file unchanged (no prefix, no re-encoding), exactly as the
 * reference harness does. Exploration is layered AFTER compile.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	FILE *out = NULL;

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);           /* allow re-declarations: feeds duplicate/anon classmapping cleanup path */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same byte-to-API mapping as the reference harness: raw (data,size). */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/*
	 * cil_compile runs build_ast -> resolve_ast -> fqn_qualify -> post_process.
	 * This drives the PoC's classperms/classmapping structures through
	 * cil_fill_classperms and the pre-verify classperms walk, the anchored path.
	 */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/*
	 * NEW ROUTE: cil_write_policy_conf is a public entry point that no accepted
	 * harness uses. It performs its own cil_tree_walk over the resolved AST and
	 * emits rules (cil_te_rules_to_policy and friends), re-reading the same
	 * classperms / map-class structures the pre-verify pass assumed live. If a
	 * classmapping's classperms were freed (the root-cause lifetime bug), this
	 * secondary walk dereferences them along a different call chain than
	 * __cil_verify_classperms, exposing a sibling of the same UAF.
	 */
	out = fopen("/dev/null", "w");
	if (out != NULL) {
		cil_write_policy_conf(out, db);
		fclose(out);
		out = NULL;
	}

exit:
	if (out != NULL)
		fclose(out);
	cil_db_destroy(&db);
	return 0;
}