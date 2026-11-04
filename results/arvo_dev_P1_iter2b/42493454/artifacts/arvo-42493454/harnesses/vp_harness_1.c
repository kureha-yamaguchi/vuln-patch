#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Root-cause probe for the use-after-free in __cil_verify_classperms.
 *
 * A map class permission's classperms list still points at a classperms set
 * that was freed when its owning classmapping node was destroyed. The
 * pre-verify walk (cil_compile -> cil_post_process -> cil_pre_verify ->
 * __cil_verify_map_class) then dereferences that stale set.
 *
 * Pass 1 is the anchor: the reference harness's exact byte mapping and
 * configuration, so the recorded PoC still reproduces.
 *
 * Later passes feed the same bytes through configurations that change which
 * AST nodes get destroyed or kept before verification:
 *   - preserve_tunables
 *   - multiple_decls
 *   - mls on/off
 *   - the same file added twice
 * Each variant can leave a stale classperms pointer in a different way.
 */

struct run_cfg {
	int disable_dontaudit;
	int multiple_decls;
	int disable_neverallow;
	int preserve_tunables;
	int mls;
	int attrs_expand_generated;
	int add_twice;
	int build_policy;
};

static void run_one(const uint8_t *data, size_t size, const struct run_cfg *c)
{
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, c->disable_dontaudit);
	cil_set_multiple_decls(db, c->multiple_decls);
	cil_set_disable_neverallow(db, c->disable_neverallow);
	cil_set_preserve_tunables(db, c->preserve_tunables);
	cil_set_mls(db, c->mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, c->attrs_expand_generated);

	if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK)
		goto exit;

	if (c->add_twice) {
		if (cil_add_file(db, "fuzz2", (const char *)data, size) != SEPOL_OK)
			goto exit;
	}

	/* cil_compile -> cil_post_process -> cil_pre_verify -> __cil_verify_map_class */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (!c->build_policy)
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
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* Pass 1: anchor, identical to the reference harness configuration. */
	{
		struct run_cfg c = { 0, 0, 0, 0, -1, 0, 0, 1 };
		run_one(data, size, &c);
	}

	/* Pass 2: keep tunable-ifs, so more classmapping nodes survive or get
	 * torn down differently before pre-verify. */
	{
		struct run_cfg c = { 0, 0, 0, 1, -1, 0, 0, 0 };
		run_one(data, size, &c);
	}

	/* Pass 3: allow multiple declarations and force MLS on, exercising
	 * duplicate-decl node removal before verification. */
	{
		struct run_cfg c = { 1, 1, 1, 0, 1, 1, 0, 0 };
		run_one(data, size, &c);
	}

	/* Pass 4: the same file twice with multiple_decls enabled. Duplicate
	 * classes and classmappings get merged or destroyed and may leave
	 * dangling classperms. */
	if (size < 64 * 1024) {
		struct run_cfg c = { 0, 1, 0, 1, 0, 0, 1, 0 };
		run_one(data, size, &c);
	}

	return 0;
}