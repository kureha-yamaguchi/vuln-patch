#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build and configure a fresh cil_db exactly like the reference harness. */
static struct cil_db *make_db(void)
{
	struct cil_db *db = NULL;
	cil_db_init(&db);
	if (db == NULL)
		return NULL;
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/*
	 * ANCHOR: feed the exact fuzzer bytes to cil_add_file the same way the
	 * reference harness does (no length prefix, no re-encoding), then drive
	 * cil_compile which runs cil_post_process -> cil_pre_verify ->
	 * __cil_verify_map_class -> __verify_map_perm_classperms ->
	 * __cil_verify_classperms. That is the crash path.
	 */
	struct cil_db *db1 = make_db();
	if (db1 == NULL)
		return 0;

	int rc1 = cil_add_file(db1, "fuzz", data, size);
	int compiled1 = -1;
	if (rc1 == SEPOL_OK) {
		compiled1 = cil_compile(db1);
	}

	/*
	 * EXPLORE / ORACLE: compilation on the same input through an
	 * independently constructed db must yield the same accept/reject
	 * decision. A heap-use-after-free in verification (the known bug class)
	 * can make the pre_verify traversal read freed classperms and return a
	 * nondeterministic result; a fix that merely reorders the free without
	 * truly decoupling the lifetimes could show up as a divergence here.
	 *
	 * This is a relation true of any correct implementation: deterministic
	 * compilation of identical, independently-parsed input.
	 */
	struct cil_db *db2 = make_db();
	int compiled2 = -1;
	if (db2 != NULL) {
		int rc2 = cil_add_file(db2, "fuzz", data, size);
		if (rc2 == SEPOL_OK) {
			compiled2 = cil_compile(db2);
		} else {
			compiled2 = rc1; /* keep parity if parse itself differs; parse is deterministic */
		}

		/* Only compare when both actually reached the compile stage. */
		if (rc1 == SEPOL_OK && rc2 == SEPOL_OK) {
			int ok1 = (compiled1 == SEPOL_OK);
			int ok2 = (compiled2 == SEPOL_OK);
			if (ok1 != ok2) {
				fprintf(stderr,
					"[oracle:deterministic-compile] "
					"identical input produced different compile results: %d vs %d\n",
					compiled1, compiled2);
				abort();
			}
		}
	}

	/*
	 * EXPLORE: if the first compile succeeded, exercise the downstream
	 * binary build path, which re-walks the AST (cil_tree_walk via
	 * cil_binary_create_allocated_pdb) and re-touches class/perm/classperms
	 * structures. This drives the same verified-but-possibly-stale data
	 * through a different consumer than the verify pass.
	 */
	if (compiled1 == SEPOL_OK) {
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db1, &pdb) == SEPOL_OK && pdb != NULL) {
			(void)sepol_policydb_optimize(pdb);
			FILE *dev_null = fopen("/dev/null", "w");
			if (dev_null != NULL) {
				struct sepol_policy_file *pf = NULL;
				if (sepol_policy_file_create(&pf) == 0) {
					sepol_policy_file_set_fp(pf, dev_null);
					(void)sepol_policydb_write(pdb, pf);
					sepol_policy_file_free(pf);
				}
				fclose(dev_null);
			}
		}
		sepol_policydb_free(pdb);
	}

	if (db2 != NULL)
		cil_db_destroy(&db2);
	cil_db_destroy(&db1);

	return 0;
}