/*
 * Sibling-bug harness for the heap-use-after-free rooted in
 * __cil_verify_classperms / classmapping teardown.
 *
 * Root cause: classmapping / classpermission teardown
 * (cil_destroy_classperms_set -> cil_destroy_classperms_list ->
 *  cil_destroy_classmapping) frees classperms structures that the
 * verification walk (__cil_verify_map_class -> __verify_map_perm_classperms
 * -> __cil_verify_classperms) may still reference. The assumption violated
 * is that any classperms object reachable from a map-class perm's
 * ->classperms list is still live at verify time.
 *
 * The original crash was found by compiling the SAME db once. Here we drive
 * the SAME input shape (raw CIL text, exactly like the reference harness:
 * (data, size) handed straight to cil_add_file) but through a DIFFERENT
 * call sequence of the region: we compile the db, and if that succeeds we
 * build the policydb and then re-verify by compiling a SECOND, freshly
 * parsed db over the IDENTICAL bytes. This exercises repeated / re-entrant
 * traversal of the verify region and lets us apply a metamorphic oracle:
 *
 *   [oracle:compile_determinism] cil_compile over identical input must
 *   yield identical success/failure. A fix that merely suppressed the
 *   reported symptom (e.g. by leaving a dangling pointer that only
 *   sometimes faults) can show up as a nondeterministic compile result
 *   even when ASan does not fire on this particular run.
 *
 * Either way the primary goal is to reach __cil_verify_classperms along a
 * second, independently-parsed traversal so the stack to any fault differs
 * from the single-compile path already covered.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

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

	/* ---- First traversal: the anchor path (same bytes-to-API mapping
	 * as the reference harness). This reaches the verify region via
	 * cil_compile -> cil_post_process -> cil_pre_verify -> ... ----- */
	struct cil_db *db1 = make_db();
	if (db1 == NULL)
		return 0;

	int rc1 = SEPOL_ERR;
	if (cil_add_file(db1, "fuzz", data, size) == SEPOL_OK)
		rc1 = cil_compile(db1);

	/* If the first compile succeeded, drive the resulting db deeper into
	 * the binary-generation region (another consumer of the same
	 * verified classperms structures), then dispose. */
	if (rc1 == SEPOL_OK) {
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db1, &pdb) == SEPOL_OK && pdb != NULL) {
			sepol_policydb_free(pdb);
			pdb = NULL;
		}
	}

	cil_db_destroy(&db1);

	/* ---- Second traversal: independently re-parse the IDENTICAL input
	 * and run the verify region again. A different db object, a fresh
	 * AST, a fresh set of classperms allocations -> a distinct stack to
	 * __cil_verify_classperms than the single-compile path already in
	 * the set. ----- */
	struct cil_db *db2 = make_db();
	if (db2 == NULL)
		return 0;

	int rc2 = SEPOL_ERR;
	if (cil_add_file(db2, "fuzz", data, size) == SEPOL_OK)
		rc2 = cil_compile(db2);

	cil_db_destroy(&db2);

	/* ---- Metamorphic oracle: two independent compiles of identical
	 * input must agree on success vs. failure. Any correct implementation
	 * is deterministic here; a divergence reveals state that leaked
	 * between runs or a dangling reference whose fate depends on
	 * allocator layout. ----- */
	int ok1 = (rc1 == SEPOL_OK);
	int ok2 = (rc2 == SEPOL_OK);
	if (ok1 != ok2) {
		fprintf(stderr,
			"[oracle:compile_determinism] identical input gave "
			"different cil_compile results: rc1=%d rc2=%d\n",
			rc1, rc2);
		abort();
	}

	return 0;
}