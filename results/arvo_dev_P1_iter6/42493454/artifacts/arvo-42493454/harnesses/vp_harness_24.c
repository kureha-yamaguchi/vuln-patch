#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* cil_write_policy_conf is a public CIL entry point that walks the resolved
 * AST and prints classperms of rules referencing map classes /
 * classpermissions. Its signature in this project is:
 *     void cil_write_policy_conf(FILE *out, struct cil_db *db);
 * It drives cil_tree_walk -> cil_te_rules_to_policy over the same resolved
 * classperms lists that the pre_verify pass reads, so it reaches the touched
 * region along a DIFFERENT route than cil_compile's cil_pre_verify. */
extern void cil_write_policy_conf(FILE *out, struct cil_db *db);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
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

	/* Same byte-to-API mapping as the reference harness: the raw fuzz bytes
	 * ARE the CIL source. This keeps the recorded PoC a valid seed. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* cil_compile builds + resolves + post-processes the AST. On the
	 * vulnerable build this may itself hit the pre_verify path, but our
	 * goal is the OUTPUT route below: if compile succeeds (the common case
	 * once the dangling list survives pre_verify, i.e. H3/H6 scenario),
	 * we drive the resolved AST through the policy.conf writer which reads
	 * the very same map-class classperms lists via cil_tree_walk. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: policy.conf output mode. cil_write_policy_conf walks the
	 * resolved AST (cil_tree_walk -> cil_te_rules_to_policy) and prints the
	 * classperms of rules referencing map classes / classpermissions. This
	 * reads the same resolved classperms lists that __evaluate_map_class /
	 * __cil_verify_classperms read, but along a distinct call chain never
	 * driven by an accepted harness. If a stale (freed) list item survived
	 * compile, it is dereferenced here. */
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