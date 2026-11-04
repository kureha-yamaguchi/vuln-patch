#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Root cause under study:
 *   cil_destroy_classmapping -> cil_destroy_classperms_list -> cil_destroy_classperms_set
 *   frees a classperms structure during AST destruction, but a dangling reference to it
 *   survives into the pre-verify walk, where __cil_verify_classperms reads freed memory.
 *
 * Original path: cil_compile -> cil_post_process -> cil_pre_verify -> cil_tree_walk ->
 *                __cil_pre_verify_helper -> __cil_verify_map_class -> cil_symtab_map ->
 *                hashtab_map -> __verify_map_perm_classperms -> __cil_verify_classperms.
 *
 * This harness keeps the same bytes-to-API mapping as the reference target
 * (cil_add_file(db, "fuzz", data, size) then cil_compile), but instead of
 * re-walking the already-known UAF path once, it:
 *
 *   (1) compiles the SAME input on TWO independent cil_db instances, in sequence,
 *       so the verify/destroy region is exercised twice with different allocator
 *       state in between (a freed-and-reused block in one run is fresh heap in the
 *       other) -- this perturbs the UAF toward a *different* innermost frame; and
 *
 *   (2) applies a determinism oracle: for identical input, a correct compiler must
 *       return the same SEPOL status both times. A use-after-free whose outcome
 *       depends on recycled heap contents can make the two runs disagree, which is
 *       a bug no sanitizer flags on its own.
 */

static int compile_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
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
		return -1000; /* distinct "rejected before compile" marker */
	}

	/* This drives the touched region:
	 * cil_compile -> cil_post_process -> cil_pre_verify -> __cil_verify_map_class ... */
	rc = cil_compile(db);

	cil_db_destroy(&db);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	/* Keep the reference harness's byte mapping: pass (data,size) straight
	 * through to cil_add_file. No length prefix, no re-encoding. */
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* First run: anchor path. May itself trigger the known UAF on the PoC. */
	int rc1 = compile_once(data, size);

	/* Second run on a fresh db from the identical bytes. The intervening
	 * teardown of run 1 recycles heap, so if run 1 left a dangling pointer
	 * live and freed it, run 2 sees a different (reused) allocation there --
	 * potentially faulting at a sibling frame, or producing a divergent rc. */
	int rc2 = compile_once(data, size);

	/* Determinism oracle: identical input must yield identical compile status.
	 * Only assert when neither run hit the pre-compile reject sentinel, so we
	 * never report on inputs the library legitimately refused differently due
	 * to parser state (which it should not, but we stay conservative). */
	if (rc1 != -1000 && rc2 != -1000) {
		if (rc1 != rc2) {
			fprintf(stderr,
				"[oracle:compile-determinism] cil_compile returned %d then %d "
				"for identical input (size=%zu) -- nondeterministic result "
				"indicates state leaking across compilations (e.g. a stale "
				"reference into freed classperms memory)\n",
				rc1, rc2, size);
			abort();
		}
	}

	return 0;
}