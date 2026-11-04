/*
 * Sibling-bug harness for the CIL classperms use-after-free root cause.
 *
 * Root cause (from the crash report): during cil_pre_verify, the map-class
 * verification walks a classmapping's classperms list that references a
 * classpermission whose backing storage was already destroyed
 * (cil_destroy_classperms_set -> ... -> cil_destroy_classmapping), i.e. the
 * verification code assumes the classperms datum it dereferences is still
 * live.  The original crash is found through cil_compile -> cil_post_process
 * -> cil_pre_verify on a single parse of the input.
 *
 * To add new evidence rather than re-find the same stack, this harness does
 * NOT simply run the reference pipeline once.  Instead it:
 *
 *   1) Keeps the exact bytes->API mapping of the reference harness
 *      (cil_add_file(db, "fuzz", data, size)), so the recorded PoC remains a
 *      valid seed.
 *
 *   2) Compiles the SAME input twice, in two freshly-initialised databases,
 *      and runs the full compile + build_policydb pipeline on each.  This
 *      exercises re-entrant / repeated use of the parse->AST->verify->destroy
 *      lifecycle, which stresses the same destroy-order assumption that the
 *      classperms verification depends on but along an independent object
 *      graph (a different allocation/free timeline reaching the same region).
 *
 *   3) Adds a metamorphic oracle: compiling the identical bytes in two
 *      independent databases must yield the same success/failure outcome.
 *      Any correct implementation is deterministic w.r.t. a fixed input and
 *      fixed options; if one compile succeeds and the other fails, something
 *      in the shared/global state of the verify/destroy region leaked across
 *      runs -- a bug no sanitizer reports.  This catches a fix that merely
 *      suppresses the UAF symptom while leaving stale cross-run state.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static int run_pipeline(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int result = 0; /* 0 = failed/aborted early, 1 = compiled OK */

	cil_db_init(&db);
	if (db == NULL)
		return -1;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto out;

	/* This is the crash-region path: cil_compile -> cil_post_process ->
	 * cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper ->
	 * __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms. */
	if (cil_compile(db) != SEPOL_OK)
		goto out;

	result = 1;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK) {
		/* still counts as a successful compile for the oracle */
		goto out;
	}

out:
	cil_db_destroy(&db);
	if (pdb != NULL)
		sepol_policydb_free(pdb);
	return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	/* Need at least a byte of policy text to be meaningful. */
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* First compile: the primary (anchor) path.  The recorded PoC reaches
	 * the classperms verification region here. */
	int r1 = run_pipeline(data, size);

	/* Second, independent compile of the identical bytes.  Repeated
	 * re-entry into the verify/destroy region with a fresh object graph
	 * stresses the same destroy-order assumption along a different
	 * allocation timeline. */
	int r2 = run_pipeline(data, size);

	/* Metamorphic oracle: identical input + identical options must produce
	 * identical compile outcomes.  A divergence means cross-run state
	 * leaked through the shared verification machinery -- a correctness
	 * violation no sanitizer flags on its own. */
	if (r1 >= 0 && r2 >= 0 && r1 != r2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical input gave "
			"different compile outcomes (%d vs %d)\n", r1, r2);
		abort();
	}

	return 0;
}