#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Declared in the supplied libsepol source excerpt. */
void cil_log(enum cil_log_level lvl, const char *msg, ...);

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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	struct cil_db *variant_db = NULL;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	char variant[1024];
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	/*
	 * Exercise a surviving direct set reference before replaying the raw
	 * input. The missing type disables the optional that owns the set.
	 * Hexadecimal identifiers preserve the full range of the four carved
	 * bytes while keeping the generated CIL syntactically valid.
	 */
	if (size >= 4) {
		n = snprintf(variant, sizeof(variant),
			     "(class file (read))"
			     "(classorder (file))"
			     "(type t%02x)"
			     "(allow t%02x t%02x cp%02x%02x)"
			     "(optional o%02x"
			     " (classpermission cp%02x%02x)"
			     " (classpermissionset cp%02x%02x (file (read)))"
			     " (allow missing%02x t%02x (file (read))))",
			     data[3], data[3], data[3], data[0], data[1],
			     data[2], data[0], data[1], data[0], data[1],
			     data[2], data[3]);
		if (n > 0 && (size_t)n < sizeof(variant)) {
			cil_db_init(&variant_db);
			configure_db(variant_db);
			if (cil_add_file(variant_db, "direct-set-variant",
					 (const uint8_t *)variant, (size_t)n)
			    == SEPOL_OK) {
				(void)cil_compile(variant_db);
			}
			cil_db_destroy(&variant_db);
		}
	}

	/*
	 * Preserve the reference harness's unmodified bytes-to-API mapping.
	 * In particular, the recorded PoC is never consumed as a prefix or
	 * replaced by the generated policy.
	 */
	cil_db_init(&db);
	configure_db(db);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;
	if (cil_compile(db) != SEPOL_OK)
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
	(void)sepol_policydb_write(pdb, pf);

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}