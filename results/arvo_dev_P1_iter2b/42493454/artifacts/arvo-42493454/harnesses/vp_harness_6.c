#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	FILE *dev_null = NULL;
	char *out_str = NULL;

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

	/* Same bytes-to-API mapping as the reference harness: raw buffer, no re-encoding. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* Anchor: compile runs cil_build_ast -> cil_resolve_ast -> cil_post_process
	 * -> cil_pre_verify -> __cil_verify_map_class -> cil_symtab_map ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms (crash site).
	 * On the vulnerable build this reproduces the known crash. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: on a fixed build where the verify UAF is gone, drive the same
	 * compiled AST through policy-conf emission and the to-string entry points.
	 * These walk the AST (cil_tree_walk / cil_block_te_rules_to_policy) and map
	 * over class/perm symtabs (cil_symtab_map -> cil_expand_class), exercising
	 * the very classperms/classmapping data whose lifetime is the root cause,
	 * along a path no accepted harness takes. */
	dev_null = fopen("/dev/null", "w");
	if (dev_null != NULL) {
		cil_write_policy_conf(dev_null, db);
	}

	if (cil_userprefixes_to_string(db, &out_str, NULL) == SEPOL_OK) {
		free(out_str);
		out_str = NULL;
	}

	if (cil_selinuxusers_to_string(db, &out_str, NULL) == SEPOL_OK) {
		free(out_str);
		out_str = NULL;
	}

	if (cil_filecons_to_string(db, &out_str, NULL) == SEPOL_OK) {
		free(out_str);
		out_str = NULL;
	}

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	return 0;
}