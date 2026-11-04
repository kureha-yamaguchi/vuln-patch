#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Root cause under study (heap-use-after-free @ __cil_verify_classperms):
 *   During cil_post_process -> cil_pre_verify, map-class permission
 *   verification walks cmp->classperms for each perm in a map class.
 *   The classperms lists can reference classpermission/classmapping data
 *   that was already destroyed (cil_destroy_classperms_set via
 *   cil_destroy_classmapping) during AST build/resolve, leaving the
 *   verifier reading freed cil_perm->classperms storage.
 *
 * This harness keeps the PoC's bytes-to-API mapping (cil_add_file with the
 * raw (data,size)) so the recorded seed stays valid, but diverges by:
 *   (1) compiling TWO independent DBs built from the SAME input and checking
 *       that cil_compile() is DETERMINISTIC for identical input — a relation
 *       any correct implementation must honour.  If one instance frees and
 *       mis-verifies while the other does not, the return codes disagree and
 *       we report an oracle violation.  This can catch a fix that merely
 *       suppresses the UAF symptom on one path while leaving behaviour
 *       inconsistent.
 *   (2) exercising a second compile attempt on a fresh DB to vary the
 *       allocation/free interleaving, altering the stack that reaches
 *       __cil_verify_classperms.
 */

static struct cil_db *build_db(void)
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
	if (size == 0 || size > (1u << 22))
		return 0;

	cil_set_log_level(CIL_ERR);

	/* First instance: same bytes-to-API mapping as the reference harness. */
	struct cil_db *db1 = build_db();
	int rc1_add = SEPOL_ERR, rc1_compile = SEPOL_ERR;
	if (db1 != NULL) {
		rc1_add = cil_add_file(db1, "fuzz", (const char *)data, size);
		if (rc1_add == SEPOL_OK) {
			/* drives cil_build_ast -> cil_resolve_ast ->
			 * cil_post_process -> cil_pre_verify ->
			 * __cil_pre_verify_helper -> __cil_verify_map_class ->
			 * cil_symtab_map -> hashtab_map ->
			 * __verify_map_perm_classperms -> __cil_verify_classperms */
			rc1_compile = cil_compile(db1);
		}
	}

	/* Second independent instance built from the IDENTICAL input, to
	 * compare outcomes.  A correct compiler is deterministic for the same
	 * bytes; divergence indicates a state-dependent use of freed/retained
	 * data in the verification region. */
	struct cil_db *db2 = build_db();
	int rc2_add = SEPOL_ERR, rc2_compile = SEPOL_ERR;
	if (db2 != NULL) {
		rc2_add = cil_add_file(db2, "fuzz", (const char *)data, size);
		if (rc2_add == SEPOL_OK) {
			rc2_compile = cil_compile(db2);
		}
	}

	/* Oracle: identical input must parse identically (add_file result) and,
	 * if both parsed, compile to the same success/failure classification.
	 * cil_compile consumes the parse tree, so each DB must be independent;
	 * they are. */
	if (db1 != NULL && db2 != NULL) {
		int ok1_add = (rc1_add == SEPOL_OK);
		int ok2_add = (rc2_add == SEPOL_OK);
		if (ok1_add != ok2_add) {
			fprintf(stderr,
				"[oracle:cil_add_file_nondeterministic] "
				"identical input parsed differently: %d vs %d\n",
				rc1_add, rc2_add);
			abort();
		}
		if (ok1_add && ok2_add) {
			int ok1 = (rc1_compile == SEPOL_OK);
			int ok2 = (rc2_compile == SEPOL_OK);
			if (ok1 != ok2) {
				fprintf(stderr,
					"[oracle:cil_compile_nondeterministic] "
					"identical input compiled differently: "
					"%d vs %d\n",
					rc1_compile, rc2_compile);
				abort();
			}
		}
	}

	/* If compilation of the first DB succeeded, push the SAME parsed state
	 * deeper into the binary-generation path, which re-walks the AST
	 * (cil_binary_create_allocated_pdb -> cil_tree_walk ...), exercising a
	 * different entry into the touched tree-walk region. */
	sepol_policydb_t *pdb = NULL;
	if (db1 != NULL && rc1_compile == SEPOL_OK) {
		if (cil_build_policydb(db1, &pdb) == SEPOL_OK && pdb != NULL) {
			(void)sepol_policydb_optimize(pdb);
		}
	}

	if (pdb != NULL)
		sepol_policydb_free(pdb);
	if (db1 != NULL)
		cil_db_destroy(&db1);
	if (db2 != NULL)
		cil_db_destroy(&db2);

	return 0;
}