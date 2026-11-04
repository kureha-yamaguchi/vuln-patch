/*
 * Sibling-bug harness for the CIL classmapping / map-class verification path.
 *
 * ORIGINAL CRASH: heap-use-after-free READ in __cil_verify_classperms, reached
 * via cil_compile -> cil_post_process -> cil_pre_verify -> cil_tree_walk ->
 * __cil_pre_verify_helper -> __cil_verify_map_class -> cil_symtab_map ->
 * hashtab_map -> __verify_map_perm_classperms -> __cil_verify_classperms.
 *
 * ROOT CAUSE (from the freed-allocation stack): the classperms list belonging
 * to a classmapping's map-perm (cil_classperms_set / cil_classpermission) is
 * destroyed by cil_destroy_classmapping during AST teardown, yet the
 * pre-verify walk still dereferences those classperms through the map class's
 * perm symtab. The verify frames assume every datum reachable from the map
 * class perm symtab still owns live classperms; a classmapping that is torn
 * down (e.g. on error, or on duplicate / self-referential declarations) breaks
 * that assumption, leaving a dangling cp->classperms.
 *
 * STRATEGY:
 *   - Anchor: keep the reference harness's exact bytes->API mapping
 *     (cil_add_file(db, "fuzz", data, size)) so the recorded PoC is a live seed.
 *   - Explore: instead of only running the generic compile pipeline once, we
 *     compile the SAME parsed source into TWO independent cil_db instances and
 *     drive each through cil_compile(). A second, independent build/verify of
 *     the same input exercises the destroy/verify ordering again from a clean
 *     state and widens the set of classmapping teardown orderings the fuzzer
 *     can reach, steering toward sibling dangling-classperms faults.
 *   - Oracle: cil_compile() on identical bytes must be deterministic in its
 *     success/failure verdict. A correct implementation cannot accept the input
 *     on one run and reject (or crash) it on an independent run of the same
 *     bytes. If the two verdicts disagree we report a determinism oracle
 *     violation -- this catches a fix that merely papers over the UAF so that
 *     behaviour becomes order/heap-state dependent.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a fresh db with the reference harness's settings and compile it on the
 * given bytes. Returns the cil_compile() result (SEPOL_OK or an error code).
 * Also, on success, drives cil_build_policydb to push through the post stage so
 * the full verify/teardown interplay is exercised. */
static int compile_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int rc;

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
		cil_db_destroy(&db);
		return SEPOL_ERR;
	}

	/* This is the call that walks the AST through cil_post_process ->
	 * cil_pre_verify -> __cil_verify_map_class -> __cil_verify_classperms,
	 * the exact region named in the crash report. */
	rc = cil_compile(db);

	if (rc == SEPOL_OK) {
		/* Push further to exercise map-class expansion / binary build,
		 * which re-walks classperms (__evaluate_map_class,
		 * cil_expand_class) from the same post-processed state. */
		if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
			sepol_policydb_free(pdb);
			pdb = NULL;
		}
	}

	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* First build: anchors on the PoC, drives the crash region. */
	int rc1 = compile_once(data, size);

	/* Second, fully independent build on identical bytes: re-runs the same
	 * classmapping build/verify/destroy ordering from a clean heap state,
	 * widening the teardown orderings reachable for sibling UAFs. */
	int rc2 = compile_once(data, size);

	/* Determinism oracle: compile verdict must not depend on heap/run state.
	 * Normalise to a boolean accept/reject -- exact error codes may differ
	 * legitimately, but accept-vs-reject on identical input must not. */
	int ok1 = (rc1 == SEPOL_OK);
	int ok2 = (rc2 == SEPOL_OK);
	if (ok1 != ok2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical input yielded "
			"accept=%d then accept=%d (rc1=%d rc2=%d)\n",
			ok1, ok2, rc1, rc2);
		abort();
	}

	return 0;
}