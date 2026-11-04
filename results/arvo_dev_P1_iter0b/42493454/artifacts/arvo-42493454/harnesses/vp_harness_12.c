/*
 * Sibling-bug harness for the CIL classmapping / classperms use-after-free
 * region (root cause: cil_destroy_classmapping frees a classperms_set that is
 * still referenced from a map-class permission's ->classperms, which the later
 * __cil_verify_classperms walk dereferences).
 *
 * Strategy to add NEW evidence rather than re-find the known crash:
 *
 *   - Keep the exact bytes-to-API mapping of the reference harness so the
 *     recorded PoC remains a valid seed (cil_add_file(db,"fuzz",data,size)).
 *
 *   - Instead of the single generic cil_compile() call the original target
 *     makes, drive the SAME parsed input through a DIFFERENT call sequence:
 *     compile the input TWICE against two independent cil_db instances built
 *     from the identical byte buffer, and cross-check the two results with a
 *     metamorphic oracle. The CIL compile pipeline (build -> resolve ->
 *     qualify -> post_process) must be deterministic: two compiles of the same
 *     input must agree on success/failure. A fix that merely papers over the
 *     symptom for one path, or that leaves dangling state so that the second
 *     compile behaves differently, is caught here where no sanitizer fires.
 *
 *   - We also exercise cil_build_policydb twice and compare, which pushes the
 *     region's post-processing / binary-generation path a second time.
 *
 * The oracle only asserts relations true of ANY correct deterministic
 * implementation, and only when the library itself accepted the input, so it
 * cannot produce false positives on rejected garbage.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a fresh db with the reference harness's exact settings, add the input
 * verbatim, and run the full compile pipeline. Returns:
 *   0  -> compile succeeded
 *   1  -> compile failed (any stage)
 * Writes 1 to *built if a policydb was successfully built, else 0.
 */
static int run_compile(const uint8_t *data, size_t size, int *built)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int compiled_ok = 1; /* assume failure */

	*built = 0;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same bytes-to-API mapping as the reference harness (no re-encoding). */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto out;

	if (cil_compile(db) != SEPOL_OK)
		goto out;

	compiled_ok = 0; /* success */

	if (cil_build_policydb(db, &pdb) == SEPOL_OK)
		*built = 1;

out:
	cil_db_destroy(&db);
	if (pdb)
		sepol_policydb_free(pdb);
	return compiled_ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* First pass: anchors on the PoC and drives the touched region
	 * (cil_compile -> cil_post_process -> cil_pre_verify ->
	 *  __cil_verify_map_class -> __cil_verify_classperms). */
	int built1 = 0;
	int r1 = run_compile(data, size, &built1);

	/* Second pass: identical input, independent db. This is the call
	 * sequence the reference harness never makes. */
	int built2 = 0;
	int r2 = run_compile(data, size, &built2);

	/* [oracle:cil_compile_determinism]
	 * Two compiles of byte-identical input against fresh, independent
	 * databases must reach the same accept/reject verdict. Any divergence
	 * indicates non-deterministic behaviour in the verify/post-process
	 * region -- e.g. use of freed/stale shared state, order-dependent
	 * hashtab iteration over a corrupted structure, or a fix that only
	 * sometimes suppresses the fault. No sanitizer checks this. */
	if (r1 != r2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] compile verdict "
			"differs across identical input: r1=%d r2=%d\n",
			r1, r2);
		abort();
	}

	/* [oracle:cil_build_determinism]
	 * If both compiles succeeded, policydb buildability must also agree:
	 * the same accepted input must be equally buildable both times. */
	if (r1 == 0 && r2 == 0 && built1 != built2) {
		fprintf(stderr,
			"[oracle:cil_build_determinism] policydb build "
			"differs across identical input: b1=%d b2=%d\n",
			built1, built2);
		abort();
	}

	return 0;
}