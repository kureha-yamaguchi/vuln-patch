#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void configure_db(struct cil_db *db)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

static void compile_variant(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	char text[1024];
	char victim[32], other[32], survivor[32];
	char missing[32], retry_missing[32];
	const char *reference;
	const char *failure;
	int n;

	if (size < 8)
		return;

	snprintf(victim, sizeof(victim), "v_%02x%02x%02x",
		 data[0], data[5], data[6]);
	snprintf(other, sizeof(other), "other_%02x%02x",
		 data[1], data[7]);
	snprintf(survivor, sizeof(survivor), "s_%02x%02x",
		 data[2], data[5]);
	snprintf(missing, sizeof(missing), "missing_%02x%02x",
		 data[3], data[6]);
	snprintf(retry_missing, sizeof(retry_missing), "retry_%02x%02x",
		 data[4], data[7]);

	/* The recorded seed selects the live reference and the failing lookup.
	 * Mutations can independently change either choice. */
	reference = (data[1] & 1) ? victim : other;
	failure = (data[3] & 1) ? victim : missing;

	n = snprintf(text, sizeof(text),
		     "(class file (read))"
		     "(classorder (file))"
		     "(classpermission %s)"
		     "(optional outer_%02x"
		       "(classpermissionset %s (%s))"
		       "(optional inner_%02x"
		         "(classpermission %s)"
		         "(classpermissionset %s (file (read)))"
		         "(classpermissionset %s (file (read)))"
		       ")"
		     ")"
		     "%s",
		     survivor, data[0], survivor, reference, data[2],
		     victim, victim, failure,
		     (data[4] & 1)
		       ? "(optional retry (classpermissionset retry_absent "
		         "(file (read))))"
		       : "");
	if (n < 0 || (size_t)n >= sizeof(text))
		return;

	cil_db_init(&db);
	if (db == NULL)
		return;
	configure_db(db);

	if (cil_add_file(db, "set-reference-variant",
			 (const uint8_t *)text, (size_t)n) == SEPOL_OK)
		(void)cil_compile(db);

	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	if (size > 16384)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* Exercise a surviving classpermissionset reference before replaying
	 * the seed through the reference harness's unchanged byte mapping. */
	compile_variant(data, size);

	cil_db_init(&db);
	if (db == NULL)
		return 0;
	configure_db(db);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto out;
	if (cil_compile(db) != SEPOL_OK)
		goto out;
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto out;
	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto out;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto out;
	if (sepol_policy_file_create(&pf) != 0)
		goto out;
	sepol_policy_file_set_fp(pf, dev_null);
	(void)sepol_policydb_write(pdb, pf);

out:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}