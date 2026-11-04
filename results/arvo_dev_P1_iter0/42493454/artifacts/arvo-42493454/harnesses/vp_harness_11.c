/*
 * Sibling-bug harness for the heap-use-after-free rooted in
 * __cil_verify_classperms / classmapping teardown.
 *
 * Root cause: a classmapping (and its classperms_set list) is destroyed
 * while map-class perms still reference it, so cil_post_process's map-class
 * verification walks freed memory. The destruction happens during AST
 * teardown / reset of the SAME db.
 *
 * This set already has a harness that drives the PoC straight through a single
 * cil_compile() and re-finds the original UAF. To add NEW evidence we do two
 * things differently:
 *
 *   1) Drive the SAME parsed input shape through a DIFFERENT call sequence:
 *      we cil_compile() ONCE into db1, then re-parse the SAME bytes into a
 *      SECOND independent db2 and cil_compile() that too. Compiling the same
 *      textual policy twice must be deterministic: either both succeed or both
 *      fail. A divergence (one succeeds, one fails) means state leaked across
 *      what should be fully-independent db objects, or the second compile
 *      walked memory the first compile freed -> reported via an oracle that no
 *      sanitizer performs.
 *
 *   2) The second compile re-exercises cil_post_process -> cil_pre_verify ->
 *      __cil_verify_map_class -> hashtab_map -> __verify_map_perm_classperms
 *      -> __cil_verify_classperms on an independently-built tree, giving the
 *      fault (if any) a different allocation lineage and thus a different
 *      stack than the recorded PoC's.
 *
 * The bytes-to-API mapping matches the reference harness exactly:
 * cil_add_file(db, "fuzz", data, size).
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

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

	/* First compile: same mapping as the reference harness. */
	struct cil_db *db1 = build_db();
	if (db1 == NULL)
		return 0;

	int add1 = cil_add_file(db1, "fuzz", data, size);
	int rc1 = -1;
	if (add1 == SEPOL_OK)
		rc1 = cil_compile(db1);

	/*
	 * Second, fully independent compile of the SAME bytes.
	 * Must be deterministic w.r.t. the first.
	 */
	struct cil_db *db2 = build_db();
	int add2 = -1;
	int rc2 = -1;
	if (db2 != NULL) {
		add2 = cil_add_file(db2, "fuzz", data, size);
		if (add2 == SEPOL_OK)
			rc2 = cil_compile(db2);
	}

	/*
	 * Oracle: two independent databases fed identical policy text must
	 * agree on acceptance. cil_add_file is pure parsing and should never
	 * diverge; cil_compile is deterministic for identical input. A
	 * disagreement signals cross-db state corruption or a stale reference
	 * surviving teardown of db1 into db2's compile -- exactly the class of
	 * fault the classmapping UAF belongs to, caught without a crash.
	 */
	if (db1 != NULL && db2 != NULL) {
		if (add1 != add2) {
			fprintf(stderr,
				"[oracle:cil_add_file_nondeterministic] "
				"add1=%d add2=%d for identical input\n",
				add1, add2);
			abort();
		}
		if (add1 == SEPOL_OK && add2 == SEPOL_OK) {
			int ok1 = (rc1 == SEPOL_OK);
			int ok2 = (rc2 == SEPOL_OK);
			if (ok1 != ok2) {
				fprintf(stderr,
					"[oracle:cil_compile_nondeterministic] "
					"rc1=%d rc2=%d for identical input\n",
					rc1, rc2);
				abort();
			}
		}
	}

	/*
	 * If the first compile succeeded, exercise the downstream binary path
	 * (another route into the post-processed tree) so any dangling
	 * classmapping reference is touched by a distinct consumer.
	 */
	if (db1 != NULL && rc1 == SEPOL_OK) {
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db1, &pdb) == SEPOL_OK) {
			sepol_policydb_optimize(pdb);
		}
		sepol_policydb_free(pdb);
	}

	cil_db_destroy(&db1);
	cil_db_destroy(&db2);
	return 0;
}