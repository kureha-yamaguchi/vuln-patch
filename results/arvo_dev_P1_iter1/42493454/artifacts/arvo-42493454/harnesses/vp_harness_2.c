#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Variant-analysis harness for the use-after-free in
 * __cil_verify_classperms. The input bytes are passed unchanged to
 * cil_add_file(), as in the reference secilc-fuzzer, so the recorded PoC
 * stays a valid seed.
 *
 * The same source is compiled several times, each time with a fresh db and
 * different compile options. Options such as multiple_decls,
 * preserve_tunables and mls change which AST nodes get destroyed or reset
 * during resolution, for example duplicate declarations, tunableif/optional
 * disabling, or block/in handling. That gives more ways for a
 * classmapping/classpermissionset list to be freed while a map class or
 * classpermission still refers to it, before cil_pre_verify walks it.
 */

static void run_one(const uint8_t *data, size_t size,
		    int disable_dontaudit, int multiple_decls,
		    int disable_neverallow, int preserve_tunables,
		    int mls, int attrs_expand_generated,
		    int full_pipeline)
{
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	if (cil_add_file(db, "fuzz", (char *)data, size) != SEPOL_OK)
		goto exit;

	/* cil_compile -> cil_post_process -> cil_pre_verify ->
	 * __cil_pre_verify_helper -> __cil_verify_map_class /
	 * __cil_verify_classpermission -> __cil_verify_classperms */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (!full_pipeline)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);

	if (sepol_policydb_write(pdb, pf) != 0)
		goto exit;

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	/* 1) Anchor: identical configuration to the reference harness. */
	run_one(data, size, 0, 0, 0, 0, -1, 0, 1);

	/* 2) Duplicate declarations allowed: duplicate classmapping /
	 *    classpermissionset nodes take different destroy paths. */
	run_one(data, size, 0, 1, 0, 0, -1, 0, 0);

	/* 3) Preserve tunables: tunableif branches are kept rather than
	 *    pruned, which changes which subtrees get destroyed. */
	run_one(data, size, 0, 0, 0, 1, -1, 0, 0);

	/* 4) Everything toggled, forced MLS and the full pipeline. */
	run_one(data, size, 1, 1, 1, 1, 1, 1, 1);

	/* 5) Forced non-MLS with multiple decls, full pipeline. */
	run_one(data, size, 0, 1, 0, 0, 0, 0, 1);

	return 0;
}