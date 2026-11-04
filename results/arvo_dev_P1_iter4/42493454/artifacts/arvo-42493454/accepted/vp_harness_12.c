#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Keep the reference harness's byte-to-API mapping EXACTLY for the anchor:
 * (data, size) is passed verbatim to cil_add_file, so the recorded PoC still
 * drives the pre_verify tree walk into __cil_verify_classperms.
 *
 * NEW ROUTE: instead of cil_build_policydb + optimize + policydb_write, this
 * harness drives the SAME compiled AST through cil_write_policy_conf(), a
 * different public entry point into the region. cil_write_policy_conf walks the
 * AST (cil_tree_walk -> cil_te_rules_to_policy and friends) re-reading the very
 * classperms/classmapping-derived structures whose liveness is the root cause,
 * so if a dangling classperms survived compile it is dereferenced along a
 * caller chain no accepted harness exercises.
 *
 * ORACLE: compile determinism. Any correct implementation must return the same
 * status for the identical input bytes; divergence between two independent
 * compiles of the same bytes indicates state corruption (e.g. a freed list
 * being read differently), which no sanitizer flags on its own.
 */

static struct cil_db *build_and_compile(const uint8_t *data, size_t size,
                                        int *compile_rc)
{
	int target = SEPOL_TARGET_SELINUX;
	int disable_dontaudit = 0;
	int multiple_decls = 0;
	int disable_neverallow = 0;
	int preserve_tunables = 0;
	int policyvers = POLICYDB_VERSION_MAX;
	int mls = -1;
	int attrs_expand_generated = 0;
	struct cil_db *db = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, policyvers);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		*compile_rc = -1000; /* parse/add failure sentinel */
		cil_db_destroy(&db);
		return NULL;
	}

	*compile_rc = cil_compile(db);
	if (*compile_rc != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}
	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	/* --- Primary route: anchor. Feed the PoC bytes verbatim (same mapping
	 * as the reference harness) so pre_verify reaches __cil_verify_classperms. */
	int rc1 = SEPOL_ERR;
	struct cil_db *db1 = build_and_compile(data, size, &rc1);

	if (db1 != NULL) {
		/* NEW public entry point into the region: walk the compiled AST via
		 * cil_write_policy_conf instead of cil_build_policydb. This reaches
		 * cil_tree_walk through cil_te_rules_to_policy and other emitters,
		 * re-reading the classperms structures along an uncovered caller
		 * chain. */
		FILE *dev_null = fopen("/dev/null", "w");
		if (dev_null != NULL) {
			cil_write_policy_conf(dev_null, db1);
			fclose(dev_null);
		}
	}

	/* --- ORACLE: compile the SAME bytes into a second, fully independent DB.
	 * The compile status must be deterministic for identical input. */
	int rc2 = SEPOL_ERR;
	struct cil_db *db2 = build_and_compile(data, size, &rc2);

	/* Only compare when both runs got past parsing (rc != -1000), because a
	 * parse-add failure is a benign rejected-input path we don't want to flag.
	 * SEPOL_OK vs non-OK must agree for any correct implementation. */
	if (rc1 != -1000 && rc2 != -1000) {
		int ok1 = (rc1 == SEPOL_OK);
		int ok2 = (rc2 == SEPOL_OK);
		if (ok1 != ok2) {
			fprintf(stderr,
				"[oracle:compile-determinism] identical input produced "
				"divergent compile status: rc1=%d rc2=%d\n", rc1, rc2);
			abort();
		}
	}

	cil_db_destroy(&db1);
	cil_db_destroy(&db2);
	return 0;
}