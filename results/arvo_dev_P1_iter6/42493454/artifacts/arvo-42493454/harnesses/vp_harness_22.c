#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3: __evaluate_map_class
 *
 * Route: cil_compile -> cil_post_process -> cil_post_db -> __evaluate_map_class
 * (cil_symtab_map over mc->perms reading cmp->classperms), a NEW route into the
 * cil_symtab_map / map-class classperms region that does NOT go through the
 * pre-verify crash frame the accepted harness already hit.
 *
 * We keep the reference harness's byte-to-API mapping EXACTLY: the entire
 * (data, size) buffer is handed to cil_add_file() as the CIL source, so the
 * recorded PoC remains a valid crashing seed. We then drive the compiled DB
 * through cil_write_policy_conf() -- a public entry point not reached by the
 * anchor crash's pre_verify path -- so that on a fixed build the whole harness
 * runs and the fuzzer explores the policy.conf-writing route (cil_tree_walk ->
 * cil_te_rules_to_policy) that walks classperms of map classes after compile.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	enum cil_log_level log_level = CIL_ERR;
	int target = SEPOL_TARGET_SELINUX;
	int disable_dontaudit = 0;
	int multiple_decls = 0;
	int disable_neverallow = 0;
	int preserve_tunables = 0;
	int policyvers = POLICYDB_VERSION_MAX;
	int mls = -1;
	int attrs_expand_generated = 0;
	struct cil_db *db = NULL;
	FILE *dev_null = NULL;

	if (size == 0)
		return 0;

	cil_set_log_level(log_level);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, policyvers);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	/* Same byte-to-API mapping as the reference harness: whole buffer is CIL. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* cil_compile drives cil_post_process -> cil_post_db -> __evaluate_map_class
	 * (cil_symtab_map over map perms) as well as cil_pre_verify. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW route the anchor set does not take: write the resolved policy.conf.
	 * This walks the AST (cil_tree_walk -> cil_te_rules_to_policy) and prints
	 * classperms of map classes / classpermissions after compile -- exercising
	 * the same stale-list assumption from a different call path. */
	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	cil_write_policy_conf(dev_null, db);

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	return 0;
}