#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* cil_write_policy_conf is declared in the project's public cil.h; it is a
 * distinct public entry point that walks the resolved AST
 * (cil_tree_walk -> cil_te_rules_to_policy) and prints classperms/class
 * common info for avrules referencing map classes / classpermissions, i.e.
 * the H4/H6 route into the same region. No accepted harness calls it. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	enum cil_log_level log_level = CIL_ERR;
	struct cil_db *db = NULL;
	FILE *out = NULL;

	if (size == 0)
		return 0;

	cil_set_log_level(log_level);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Feed the fuzz bytes to the API exactly as the reference harness does:
	 * raw (data, size), no length prefix, no re-encoding. This keeps the
	 * recorded PoC a valid seed. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* Resolve/qualify/post-process the AST. This is where an optional that
	 * fails to resolve is disabled and its classmapping/classpermissionset
	 * subtree is destroyed while the map class's / class's resolved perm
	 * pointers (cil_resolve_classcommon's class->common / class->perms, the
	 * H4 branch) survive. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* DIVERGE: instead of cil_build_policydb(), drive the same compiled DB
	 * through the policy.conf writer. This is a different public entry point
	 * that re-walks the resolved AST via cil_tree_walk and reads classperms /
	 * class-common state of the surviving map class / class objects. If the
	 * reset left stale resolved pointers (the same root cause), this route
	 * dereferences them during output rather than during build. */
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