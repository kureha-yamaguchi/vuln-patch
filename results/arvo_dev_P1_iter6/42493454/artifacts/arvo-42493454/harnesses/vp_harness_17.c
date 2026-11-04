#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* cil_write_policy_conf is a public CIL entry point that is not exposed in
 * every version of <sepol/cil/cil.h>; declare it to match the project
 * prototype (FILE *filp, struct cil_db *db). This routes the resolved AST
 * through cil_te_rules_to_policy, which walks classperms lists of map
 * classes / classpermissions -- the same lists the root-cause UAF concerns,
 * but along the policy.conf output path rather than pre-verify. */
extern int cil_write_policy_conf(FILE *filp, struct cil_db *db);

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

	/* Keep the reference harness's byte-to-API mapping exactly: the whole
	 * (data,size) buffer becomes the CIL source, no prefix, no re-encode.
	 * This makes the recorded PoC a valid seed and anchors us at the same
	 * parsed/resolved state. cil_compile runs resolve (which disables the
	 * failing optional and destroys the classmapping subtree) and
	 * pre-verify -- so on the vulnerable build the PoC still trips the
	 * known UAF inside __cil_verify_classperms here. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: on a build where compile succeeds (fix suppresses the
	 * pre-verify crash, or mutated input keeps the AST consistent through
	 * verify), drive the resolved AST through the policy.conf writer, a
	 * public entry point no accepted harness calls. cil_write_policy_conf
	 * -> cil_te_rules_to_policy walks avrule / classmapping classperms
	 * lists and dereferences cp->perms / cmp->classperms -- the exact
	 * dangling-list members from the root cause -- along a different call
	 * graph (cil_tree_walk from cil_te_rules_to_policy, not cil_pre_verify).
	 * A stale list that pre-verify no longer catches is read here. */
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