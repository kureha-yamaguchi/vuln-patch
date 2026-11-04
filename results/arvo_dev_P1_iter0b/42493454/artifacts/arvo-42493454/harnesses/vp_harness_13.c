/*
 * Sibling-bug harness for the CIL classmapping / classperms root cause.
 *
 * ROOT CAUSE (from the crash report): __cil_verify_classperms walks a
 * cil_list of classperms that was ALREADY DESTROYED by
 * cil_destroy_classmapping -> cil_destroy_classperms_list ->
 * cil_destroy_classperms_set during tree teardown. The verify pass and the
 * destroy pass disagree about the lifetime/ownership of the classperms list
 * reachable from a map class's perm symtab.
 *
 * The already-found crash is reached by: compile a PoC once, let
 * cil_post_process -> cil_pre_verify -> __cil_verify_map_class walk the stale
 * list. This harness deliberately DIVERGES from that single-shot path:
 *
 *   - It compiles the SAME input shape (same bytes->cil_add_file mapping as
 *     the reference harness, so the seeded PoC stays valid).
 *   - It then drives the SAME db through a DIFFERENT call sequence: it
 *     attempts to build the binary policydb and (re-)exercise post handling,
 *     and most importantly it runs a SECOND independent compile of the same
 *     input into a FRESH db. If the first compile left dangling ownership
 *     that corrupts global/shared state, the second compile of identical
 *     bytes diverges in return code -> that divergence is an oracle a
 *     sanitizer never reports.
 *
 * Two distinct ways to win are attempted:
 *   (1) reach the touched region (map-class verify) via a different
 *       call order (build_policydb after an already-failed/odd compile),
 *       so the innermost stack to any fault differs from the recorded one;
 *   (2) metamorphic oracle [oracle:cil-compile-determinism]: compiling the
 *       exact same bytes twice, into two fresh independent cil_db objects,
 *       MUST yield the same success/failure verdict. Any correct, pure
 *       front-end is deterministic w.r.t. a single input file. A mismatch
 *       means state leaked across the (supposedly independent) compiles,
 *       which is exactly the ownership/lifetime confusion at the root here.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build and compile the given bytes into a fresh db using the same
 * bytes->API mapping as the reference harness. Returns the cil_compile
 * verdict (SEPOL_OK or an error). *out_db receives the db (caller frees). */
static int compile_fresh(const uint8_t *data, size_t size, struct cil_db **out_db)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		*out_db = db;
		return SEPOL_ERR;
	}

	int rc = cil_compile(db);
	*out_db = db;
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* --- Pass 1: compile the PoC-shaped input into a fresh db. ---
	 * This routes the same input through cil_compile -> cil_post_process ->
	 * cil_pre_verify -> __cil_verify_map_class, i.e. the touched region. */
	struct cil_db *db1 = NULL;
	int rc1 = compile_fresh(data, size, &db1);

	/* If pass 1 compiled successfully, drive the SAME db deeper through a
	 * different downstream call than the reference harness order, so if a
	 * use-after-free or dangling-list read lurks in binary generation that
	 * re-walks the (possibly stale) classperms structures, we reach it with
	 * a different innermost frame / stack than the recorded crash. */
	sepol_policydb_t *pdb = NULL;
	if (rc1 == SEPOL_OK && db1 != NULL) {
		if (cil_build_policydb(db1, &pdb) == SEPOL_OK && pdb != NULL) {
			/* optimize re-touches policy structures; exercise it */
			(void)sepol_policydb_optimize(pdb);
		}
	}

	/* --- Pass 2: compile the EXACT SAME bytes into a second, fully
	 * independent db. A correct deterministic front-end must produce the
	 * same verdict. --- */
	struct cil_db *db2 = NULL;
	int rc2 = compile_fresh(data, size, &db2);

	/* Oracle: determinism of the compile verdict for identical input into
	 * independent databases. A disagreement reveals cross-compile state
	 * leakage consistent with the ownership/lifetime confusion at the root
	 * of the known use-after-free. */
	int ok1 = (rc1 == SEPOL_OK);
	int ok2 = (rc2 == SEPOL_OK);
	if (ok1 != ok2) {
		fprintf(stderr,
			"[oracle:cil-compile-determinism] identical input gave "
			"different compile verdicts: pass1=%d pass2=%d\n",
			rc1, rc2);
		abort();
	}

	/* teardown */
	if (pdb != NULL)
		sepol_policydb_free(pdb);
	if (db1 != NULL)
		cil_db_destroy(&db1);
	if (db2 != NULL)
		cil_db_destroy(&db2);

	return 0;
}