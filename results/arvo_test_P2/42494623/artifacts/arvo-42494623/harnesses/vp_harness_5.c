#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build and compile one db from the fuzzed bytes with a given option profile.
 * Returns the (possibly NULL) policydb produced; caller frees. */
static sepol_policydb_t *compile_profile(const uint8_t *data, size_t size,
                                         int preserve_tunables,
                                         int multiple_decls,
                                         int disable_neverallow,
                                         int mls)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return NULL;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto out;

	/* cil_compile walks resolve -> (on optional-disable) reset AST path,
	 * which is the touched region. */
	if (cil_compile(db) != SEPOL_OK)
		goto out;

	/* cil_build_policydb -> cil_binary_create_allocated_pdb -> cil_tree_walk,
	 * a distinct route into the tree-walk machinery of the region. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK) {
		if (pdb != NULL) {
			sepol_policydb_free(pdb);
			pdb = NULL;
		}
	}

out:
	cil_db_destroy(&db);
	return pdb;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* NEW ROUTE: first drive the same bytes through a db configured with
	 * preserve_tunables + multiple_decls enabled.  This changes how optional
	 * / tunable / classmapping declarations are built and later reset during
	 * the re-resolve pass, reaching cil_reset_classperms_* along a parsed
	 * state the reference harness (all options zero) never produces.  The
	 * binary-creation path (cil_build_policydb) adds a cil_tree_walk route. */
	sepol_policydb_t *pdb_a =
		compile_profile(data, size,
				/*preserve_tunables=*/1,
				/*multiple_decls=*/1,
				/*disable_neverallow=*/1,
				/*mls=*/-1);

	/* Second independent pass with a different option profile over the very
	 * same bytes.  Running two fully independent compile/reset cycles in one
	 * invocation exercises re-entrant use of the reset machinery and any
	 * process-global state left behind by the first cycle. */
	sepol_policydb_t *pdb_b =
		compile_profile(data, size,
				/*preserve_tunables=*/0,
				/*multiple_decls=*/0,
				/*disable_neverallow=*/0,
				/*mls=*/1);

	/* ANCHOR: reproduce the reference harness's exact bytes-to-API mapping so
	 * the recorded PoC remains a valid seed and still drives the compile ->
	 * resolve -> reset path that contains cil_reset_classpermission. */
	{
		struct cil_db *db = NULL;
		sepol_policydb_t *pdb = NULL;

		cil_db_init(&db);
		if (db != NULL) {
			cil_set_disable_dontaudit(db, 0);
			cil_set_multiple_decls(db, 0);
			cil_set_disable_neverallow(db, 0);
			cil_set_preserve_tunables(db, 0);
			cil_set_mls(db, -1);
			cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
			cil_set_policy_version(db, POLICYDB_VERSION_MAX);
			cil_set_attrs_expand_generated(db, 0);

			if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK) {
				if (cil_compile(db) == SEPOL_OK) {
					if (cil_build_policydb(db, &pdb) != SEPOL_OK) {
						if (pdb != NULL) {
							sepol_policydb_free(pdb);
							pdb = NULL;
						}
					}
				}
			}
			cil_db_destroy(&db);
			if (pdb != NULL)
				sepol_policydb_free(pdb);
		}
	}

	if (pdb_a != NULL)
		sepol_policydb_free(pdb_a);
	if (pdb_b != NULL)
		sepol_policydb_free(pdb_b);

	return 0;
}