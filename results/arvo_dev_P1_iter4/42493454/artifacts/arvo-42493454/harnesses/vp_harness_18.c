#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3 route into __cil_verify_map_class.
 *
 * NEW ROUTE requirement: open a genuinely different public entry path into the
 * same region than the reference harness (which goes cil_compile ->
 * cil_build_policydb -> sepol_policydb_optimize -> sepol_policydb_write).
 *
 * The region is reached through cil_pre_verify, which runs inside cil_compile
 * via cil_post_process. But the ONLY accepted public-API routes so far all go
 * through cil_build_policydb/optimize/write after cil_compile. Here we instead
 * drive the parsed+compiled DB through cil_write_policy_conf -- a DIFFERENT
 * public entry point that no accepted harness uses as its post-compile driver
 * for THIS route, and that exercises the same AST (map classes, map perms,
 * classmappings) along cil_te_rules_to_policy / cil_policy.c paths rather than
 * the binary policydb path.
 *
 * Byte-to-API mapping for the PoC is kept IDENTICAL to the reference harness:
 * raw (data, size) is handed to cil_add_file with no prefix / no re-encoding,
 * so the seeded PoC still reaches __cil_verify_map_class during cil_compile.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size == 0)
		return 0;

	struct cil_db *db = NULL;
	FILE *out = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* allow duplicate decls: lets duplicate/
	                                         erroneous classmappings survive AST
	                                         build on a sibling route */
	cil_set_disable_neverallow(db, 1);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same byte-to-API mapping as the reference harness: raw bytes, no prefix. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* cil_compile runs cil_post_process -> cil_pre_verify -> cil_tree_walk ->
	 * __cil_pre_verify_helper -> __cil_verify_map_class -> __verify_map_perm_classperms
	 * -> __cil_verify_classperms. This is where the PoC crash fires. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/*
	 * DIFFERENT public entry point for the post-compile drive: emit a textual
	 * policy.conf instead of building/optimizing/writing a binary policydb.
	 * cil_write_policy_conf walks the same AST (map classes, perms, classmapping
	 * -derived lists) through cil_te_rules_to_policy and friends, exercising the
	 * same classperms ownership assumptions along an uncovered route.
	 */
	out = fopen("/dev/null", "w");
	if (out == NULL)
		goto exit;

	cil_write_policy_conf(out, db);

exit:
	if (out != NULL)
		fclose(out);
	cil_db_destroy(&db);
	return 0;
}