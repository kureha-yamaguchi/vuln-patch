#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build and configure a cil_db the same way the reference harness does. */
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
	 * Route 1: drive the exact PoC bytes through cil_compile, then push the
	 * resulting (verified/post-processed) database into cil_build_policydb.
	 * cil_build_policydb walks the AST again via cil_tree_walk through
	 * cil_binary_create_allocated_pdb -- a different parent call graph into
	 * the same tree-walk / symtab-map region than the pre_verify route the
	 * known crash took, so a dangling classperms/classmapping reference can
	 * surface here on a different innermost frame.
	 */
	struct cil_db *db1 = make_db();
	if (db1 != NULL) {
		if (cil_add_file(db1, "fuzz", data, size) == SEPOL_OK) {
			if (cil_compile(db1) == SEPOL_OK) {
				sepol_policydb_t *pdb = NULL;
				if (cil_build_policydb(db1, &pdb) == SEPOL_OK) {
					/* exercise the written-out path too */
					sepol_policydb_optimize(pdb);
				}
				if (pdb != NULL)
					sepol_policydb_free(pdb);
			}
		}
		cil_db_destroy(&db1);
	}

	/*
	 * Route 2: re-entrant use -- parse the SAME bytes into a fresh database
	 * and compile again. This re-runs the full
	 * cil_compile -> cil_post_process -> cil_pre_verify -> cil_tree_walk ->
	 * __cil_pre_verify_helper -> __cil_verify_map_class -> cil_symtab_map ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms chain a second
	 * time. If the first compile left any shared/global state dangling (the
	 * classperms-set free is the root cause), the second pass can re-read it
	 * along the same frames but reached independently, which the single-pass
	 * fix path may not have hardened.
	 */
	struct cil_db *db2 = make_db();
	if (db2 != NULL) {
		if (cil_add_file(db2, "fuzz", data, size) == SEPOL_OK) {
			(void)cil_compile(db2);
		}
		cil_db_destroy(&db2);
	}

	return 0;
}