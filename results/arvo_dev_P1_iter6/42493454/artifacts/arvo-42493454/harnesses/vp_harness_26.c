#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3 route: drive the resolved CIL database into cil_write_policy_conf()
 * (the policy.conf text writer), a public entry point that NO accepted
 * harness calls. This walks the AST via cil_te_rules_to_policy /
 * cil_tree_walk after compile, reading classperms of map classes and
 * classpermissions. The same root cause (a classperms list whose items
 * were freed when a disabled optional's subtree was destroyed, but never
 * cleared from the map perm / classpermission) is read here through a
 * different consumer than __cil_verify_classperms.
 *
 * The declared prototype in this project's header is:
 *   void cil_write_policy_conf(FILE *out, struct cil_db *db);
 *
 * We keep the reference harness's byte->API mapping exactly: the whole
 * (data, size) buffer is handed to cil_add_file unmodified, so the
 * recorded PoC remains a valid crashing seed. We then explore by taking
 * the resolved db down the policy.conf writer route instead of (and in
 * addition to) the binary policydb route.
 */

extern void cil_write_policy_conf(FILE *out, struct cil_db *db);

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

	/* Same byte->API mapping as the reference harness: feed the whole
	 * buffer verbatim so the recorded PoC remains a valid seed. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: the policy.conf text writer. This is a public entry
	 * point not used by any accepted harness. It walks the resolved AST
	 * via cil_tree_walk -> cil_te_rules_to_policy and reads the same
	 * classperms lists that the verify path reads, exercising the root
	 * cause through a different consumer and call order. */
	dev_null = fopen("/dev/null", "w");
	if (dev_null != NULL) {
		cil_write_policy_conf(dev_null, db);
		fclose(dev_null);
		dev_null = NULL;
	}

exit:
	cil_db_destroy(&db);
	return 0;
}