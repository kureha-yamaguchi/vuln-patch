#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Swallow log output so that INFO-level logging (which exercises cil_log /
 * cil_tree_log formatting on the "Resetting declarations" path) is cheap. */
static unsigned long g_log_count;
static void quiet_log_handler(int lvl, const char *msg)
{
	(void)lvl;
	if (msg != NULL)
		g_log_count += (unsigned long)(msg[0] != '\0');
}

static void configure_db(struct cil_db *db, size_t size, int variant)
{
	int handle_unknown_choices[3] = {
		SEPOL_DENY_UNKNOWN, SEPOL_REJECT_UNKNOWN, SEPOL_ALLOW_UNKNOWN
	};

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, (int)((size >> 1) & 1));
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, (int)((size >> 2) & 1));
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, variant);
	cil_set_attrs_expand_size(db, 1 + (unsigned)(size % 3));
	cil_set_handle_unknown(db, handle_unknown_choices[size % 3]);
}

/* Compile the input once in a fresh db; returns compile rc, or 1 if the
 * input could not even be added. Leaves the db alive for the caller. */
static int compile_once(const uint8_t *data, size_t size, int variant,
			struct cil_db **out_db)
{
	struct cil_db *db = NULL;
	int rc;

	cil_db_init(&db);
	configure_db(db, size, variant);

	if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK) {
		*out_db = db;
		return 1;
	}

	rc = cil_compile(db);
	*out_db = db;
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	struct cil_db *db2 = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	int rc1, rc2;

	/* INFO level + custom handler: the optional-disable / reset route logs
	 * at INFO, so this drives the logging plumbing on the same path. */
	cil_set_log_handler(quiet_log_handler);
	cil_set_log_level(CIL_INFO);

	rc1 = compile_once(data, size, 0, &db);
	if (rc1 == 1)
		goto exit;

	/* Metamorphic oracle: compiling the same bytes in an independent db
	 * with an output-only option flipped must give the same verdict. */
	rc2 = compile_once(data, size, 1, &db2);
	if (rc2 != 1 && ((rc1 == SEPOL_OK) != (rc2 == SEPOL_OK))) {
		fprintf(stderr, "[oracle:compile-determinism] rc1=%d rc2=%d\n",
			rc1, rc2);
		abort();
	}
	cil_db_destroy(&db2);

	if (rc1 != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	/* Walk the resolved AST (which went through reset/re-resolve) via
	 * the policy.conf writer (cil_gather_statements). */
	cil_write_policy_conf(dev_null, db);

	{
		char *out = NULL;
		size_t out_sz = 0;
		if (cil_filecons_to_string(db, &out, &out_sz) == SEPOL_OK)
			free(out);
		out = NULL; out_sz = 0;
		if (cil_selinuxusers_to_string(db, &out, &out_sz) == SEPOL_OK)
			free(out);
		out = NULL; out_sz = 0;
		if (cil_userprefixes_to_string(db, &out, &out_sz) == SEPOL_OK)
			free(out);
	}

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);
	(void)sepol_policydb_write(pdb, pf);

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	if (db2 != NULL)
		cil_db_destroy(&db2);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}