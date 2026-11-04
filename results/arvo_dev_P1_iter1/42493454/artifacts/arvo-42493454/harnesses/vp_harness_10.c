#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Root cause under study (OSS-Fuzz / ARVO, selinux secilc):
 *
 *   __cil_verify_classperms reads cmp->classperms (a struct cil_list*)
 *   belonging to a cil_perm that lives in a map class's perm symtab.
 *   The crash is a heap-use-after-free: the classperms list reachable from
 *   that perm was already freed via cil_destroy_classmapping ->
 *   cil_destroy_classperms_list -> cil_destroy_classperms_set during tree
 *   teardown of a classmapping node, yet the map-class perm still references
 *   it when cil_pre_verify walks the AST and calls into the map-class
 *   verifier.
 *
 *   The underlying invariant the vulnerable frame assumes is:
 *       "every classperms list reachable from a parsed/compiled AST node is
 *        still live for the whole duration of compilation."
 *   A sibling bug is any OTHER way that invariant is violated, or any other
 *   lifetime/ownership confusion between the classmapping-owned classperms
 *   and the map-class perm that aliases them.
 *
 * This harness differs from the already-walked path in TWO ways:
 *
 *   1) Instead of a single compile of the PoC bytes, it drives the SAME
 *      input shape through a RE-ENTRANT / repeated-use sequence: it compiles
 *      the input once in one db, then builds a SECOND independent db from the
 *      same bytes, and compiles that too. If the classperms aliasing causes
 *      cross-db or second-pass lifetime confusion (a different stack into the
 *      touched region, or a double-free / different innermost frame), that is
 *      a distinct finding.
 *
 *   2) It adds a tagged metamorphic/oracle check that no sanitizer performs:
 *      compilation of the same immutable bytes must be deterministic in its
 *      success/failure verdict. Two cil_db objects fed identical source must
 *      agree on whether cil_compile succeeds. A disagreement reveals
 *      state-dependent behaviour in the verify/post region (e.g. reliance on
 *      freed-and-reused memory producing nondeterministic results) that a
 *      heap-use-after-free fix which merely suppressed the ASan symptom would
 *      leave behind.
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
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* Same bytes-to-API mapping as the reference harness: feed the raw
	 * (data, size) buffer directly to cil_add_file. The PoC therefore
	 * remains a valid seed. */

	/* --- First db: compile the PoC shape. This walks the AST and enters
	 * the touched verify region (cil_compile -> cil_post_process ->
	 * cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper ->
	 * __cil_verify_map_class -> __verify_map_perm_classperms ->
	 * __cil_verify_classperms). --- */
	struct cil_db *db1 = build_db();
	if (db1 == NULL)
		return 0;

	int rc1 = SEPOL_ERR;
	if (cil_add_file(db1, "fuzz", data, size) == SEPOL_OK)
		rc1 = cil_compile(db1);

	/* --- Second db from the SAME immutable bytes. Re-entrant use: a
	 * fresh, independent compile. If the classperms aliasing causes
	 * cross-instance corruption or the allocator reuses the slab that
	 * held the first db's freed classperms, this second walk into the
	 * same region can surface a different stack / different fault. --- */
	struct cil_db *db2 = build_db();
	int rc2 = SEPOL_ERR;
	int have_rc2 = 0;
	if (db2 != NULL) {
		if (cil_add_file(db2, "fuzz", data, size) == SEPOL_OK) {
			rc2 = cil_compile(db2);
			have_rc2 = 1;
		}
	}

	/* --- Oracle: deterministic verdict for identical source. Both
	 * compiles consumed byte-for-byte identical input with identical db
	 * configuration, so a correct implementation must reach the same
	 * success/failure verdict. A divergence implies the verify/post
	 * region's outcome depended on heap state that differed between the
	 * two runs (classic symptom of a lifetime bug that a surface-level
	 * fix left in place). --- */
	if (have_rc2) {
		int ok1 = (rc1 == SEPOL_OK);
		int ok2 = (rc2 == SEPOL_OK);
		if (ok1 != ok2) {
			fprintf(stderr,
				"[oracle:cil_compile_determinism] identical source "
				"produced divergent verdicts: rc1=%d rc2=%d\n",
				rc1, rc2);
			abort();
		}
	}

	/* --- If the first compile succeeded, exercise downstream consumers
	 * of the (now verified) classperms, pushing the same compiled state
	 * through additional call paths in the region. --- */
	if (rc1 == SEPOL_OK) {
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db1, &pdb) == SEPOL_OK) {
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

	cil_db_destroy(&db2);
	cil_db_destroy(&db1);
	return 0;
}