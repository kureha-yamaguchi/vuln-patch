#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H5: cil_destroy_classperms_list aliased-ownership route.
 *
 * Anchor: keep the reference harness byte->API mapping EXACTLY --
 * (data,size) is handed straight to cil_add_file + cil_compile, so the
 * recorded PoC still drives cil_pre_verify -> __cil_verify_map_class ->
 * __verify_map_perm_classperms -> __cil_verify_classperms with the same
 * dangling classperms list.
 *
 * New route: before re-triggering the anchor path we first drive the SAME
 * bytes through a second cil_db configured with cil_set_multiple_decls()
 * enabled. Allowing multiple declarations changes the AST build / resolve
 * ordering around classmapping and classpermissionset teardown
 * (cil_destroy_classperms_list), exercising the aliased-ownership free site
 * along a configuration no accepted harness uses. On the fixed build the
 * anchor no longer crashes, so this alternate-config pass actually runs and
 * the fuzzer can explore classperms teardown under multiple_decls.
 */

static void run_db(const uint8_t *data, size_t size, int multiple_decls)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Exact byte->API mapping from the reference harness. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/*
	 * New route first: compile the same bytes with multiple_decls enabled.
	 * This reaches the classmapping / classpermissionset build+teardown
	 * region (cil_destroy_classperms_list -> cil_destroy_classperms_set)
	 * under a configuration the accepted harnesses do not exercise, and
	 * drives cil_post_process -> cil_pre_verify -> __cil_verify_map_class
	 * along the altered declaration ordering.
	 */
	run_db(data, size, 1);

	/*
	 * Anchor: identical byte->API mapping to the reference harness so the
	 * recorded PoC still reaches __cil_verify_classperms with the dangling
	 * aliased classperms list.
	 */
	run_db(data, size, 0);

	return 0;
}