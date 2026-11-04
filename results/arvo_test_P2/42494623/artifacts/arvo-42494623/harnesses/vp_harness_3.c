#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Route: install a project log handler and raise the log level to INFO so
 * every cil_log()/cil_tree_log() emitted during resolution (including the
 * "Resetting declarations" path that leads into cil_reset_ast) is routed
 * through cil_set_log_handler's callback. We count reset events and compile
 * the same bytes twice in independent databases to check determinism.
 */

static unsigned long g_log_msgs;
static unsigned long g_reset_msgs;

static void fuzz_log_handler(int lvl, const char *msg)
{
	(void)lvl;
	g_log_msgs++;
	if (msg != NULL && strstr(msg, "Resetting declarations") != NULL)
		g_reset_msgs++;
}

static void configure_db(struct cil_db *db, int preserve_tunables)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	struct cil_db *db2 = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	int rc1, rc2;
	unsigned long resets1, resets2;

	cil_set_log_handler(fuzz_log_handler);
	cil_set_log_level(CIL_INFO);

	/* ---- First compilation (anchored: same bytes, same mapping) ---- */
	g_log_msgs = 0;
	g_reset_msgs = 0;
	cil_db_init(&db);
	configure_db(db, 0);

	if (cil_add_file(db, "fuzz", (char *)data, size) != SEPOL_OK)
		goto exit;

	rc1 = cil_compile(db);
	resets1 = g_reset_msgs;

	/* ---- Second compilation of identical bytes in a fresh db ---- */
	g_log_msgs = 0;
	g_reset_msgs = 0;
	cil_db_init(&db2);
	configure_db(db2, 0);
	if (cil_add_file(db2, "fuzz", (char *)data, size) != SEPOL_OK) {
		fprintf(stderr, "[oracle:add_file_nondet] second cil_add_file failed on identical input\n");
		abort();
	}
	rc2 = cil_compile(db2);
	resets2 = g_reset_msgs;

	if ((rc1 == SEPOL_OK) != (rc2 == SEPOL_OK)) {
		fprintf(stderr, "[oracle:compile_nondet] cil_compile rc differs on identical input (%d vs %d)\n", rc1, rc2);
		abort();
	}
	if (rc1 == SEPOL_OK && resets1 != resets2) {
		fprintf(stderr, "[oracle:reset_nondet] reset count differs on identical input (%lu vs %lu)\n", resets1, resets2);
		abort();
	}

	cil_db_destroy(&db2);
	db2 = NULL;

	if (rc1 != SEPOL_OK)
		goto exit;

	cil_set_log_level(CIL_ERR);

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
	if (db2 != NULL)
		cil_db_destroy(&db2);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	cil_set_log_level(CIL_ERR);
	return 0;
}