#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* H8 route: drive the recorded PoC bytes (exact reference mapping) through
 * cil_compile, then open a NEW route into the same region via the policy.conf
 * writer (cil_write_policy_conf -> cil_te_rules_to_policy -> cil_expand_class),
 * a public entry point no accepted harness calls. This walks the same AST that
 * carries map-class / classperms structures, exercising the construction- and
 * export-side mirrors of the classperms lifetime assumption. */

static struct cil_db *build_db_from_bytes(const uint8_t *data, size_t size,
                                          int multiple_decls)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* EXACT reference byte-to-API mapping: pass (data, size) straight in. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}

	if (cil_compile(db) != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}

	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* Anchor: compile the PoC bytes exactly as the reference harness does.
	 * On the vulnerable build this reaches __cil_verify_classperms through
	 * cil_pre_verify inside cil_post_process inside cil_compile. */
	struct cil_db *db = build_db_from_bytes(data, size, 0);
	if (db == NULL)
		return 0;

	/* NEW ROUTE 1: export the compiled AST as a policy.conf text. This drives
	 * the same map-class / classperms-bearing AST through cil_write_policy_conf
	 * -> cil_te_rules_to_policy / cil_expand_class, route-in functions not yet
	 * exercised by this set, where classperms/class structures are walked
	 * again under the same liveness assumption. */
	FILE *dev_null = fopen("/dev/null", "w");
	if (dev_null != NULL) {
		(void)cil_write_policy_conf(dev_null, db);
		fclose(dev_null);
	}

	/* NEW ROUTE 2: the string-export entry points walk resolved contexts and
	 * classperms-derived data across different AST subtrees. */
	{
		char *out = NULL;
		if (cil_filecons_to_string(db, &out, NULL) == SEPOL_OK && out != NULL)
			free(out);
		out = NULL;
		if (cil_selinuxusers_to_string(db, &out, NULL) == SEPOL_OK && out != NULL)
			free(out);
		out = NULL;
		if (cil_userprefixes_to_string(db, &out, NULL) == SEPOL_OK && out != NULL)
			free(out);
	}

	cil_db_destroy(&db);

	/* NEW ROUTE 3: re-entrant compile of the SAME bytes with multiple_decls
	 * enabled. This changes the build/resolve path for duplicate/re-declared
	 * classmapping and classpermission declarations (the exact condition the
	 * root cause names: a classmapping whose classperms were already destroyed
	 * via a duplicate/anonymous path), driving cil_fill_classperms cleanup and
	 * the destroy->verify lifetime window along a route the single-decl PoC
	 * path does not exercise. */
	{
		struct cil_db *db2 = build_db_from_bytes(data, size, 1);
		if (db2 != NULL) {
			FILE *dn = fopen("/dev/null", "w");
			if (dn != NULL) {
				(void)cil_write_policy_conf(dn, db2);
				fclose(dn);
			}
			cil_db_destroy(&db2);
		}
	}

	return 0;
}