#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H6: drive the resolved/compiled AST into cil_write_policy_conf
 * (policy.conf output mode), which walks the AST via
 * cil_block_te_rules_to_policy -> cil_tree_walk and reads classperms
 * of avrules referencing a map class / classpermission.  This is a
 * parallel site to the pre_verify crash: the same stale classperms
 * list is read during policy.conf emission.
 *
 * Route not taken by the reference harness: cil_write_policy_conf.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	enum cil_log_level log_level = CIL_ERR;
	FILE *dev_null = NULL;
	int target = SEPOL_TARGET_SELINUX;
	int disable_dontaudit = 0;
	int multiple_decls = 0;
	int disable_neverallow = 0;
	int preserve_tunables = 0;
	int policyvers = POLICYDB_VERSION_MAX;
	int mls = -1;
	int attrs_expand_generated = 0;
	struct cil_db *db = NULL;

	/* Carve a couple of control bytes from the front, then treat the
	 * remainder as the CIL source so the recorded PoC remains a valid
	 * seed (same bytes-to-API mapping: pass the payload to cil_add_file). */
	if (size < 1)
		return 0;

	/* Use the whole input as the CIL source so the PoC seed is valid.
	 * The fuzzer's mutations of the PoC vary the input; we take a
	 * different deep route on it. */
	const uint8_t *src = data;
	size_t src_size = size;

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

	if (cil_add_file(db, "fuzz", src, src_size) != SEPOL_OK)
		goto exit;

	/* cil_compile runs build_ast -> resolve_ast (optional disabling and
	 * reset happen here) -> fqn -> post_process (pre_verify, the PoC's
	 * crash site). If compile succeeds, drive the SAME resolved AST into
	 * the policy.conf writer, which is a different walk over classperms. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	/* NEW ROUTE: emit policy.conf. This walks the AST via
	 * cil_block_te_rules_to_policy / cil_tree_walk and reads the
	 * classperms lists of avrules referencing map classes /
	 * classpermissions -- the same lists implicated by the root cause. */
	(void)cil_write_policy_conf(dev_null, db);

exit:
	if (dev_null != NULL)
		fclose(dev_null);

	cil_db_destroy(&db);
	return 0;
}