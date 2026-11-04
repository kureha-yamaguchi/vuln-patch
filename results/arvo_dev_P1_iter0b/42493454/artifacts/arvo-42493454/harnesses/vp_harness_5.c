#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-bug probe for the heap-use-after-free rooted in
 * cil_destroy_classmapping freeing classperms that __cil_verify_classperms
 * later reads during cil_pre_verify's map-class hashtab walk.
 *
 * Instead of re-walking the ONE recorded path (single cil_compile of the PoC),
 * we drive the SAME input shape through a DIFFERENT call sequence:
 *
 *   - Compile the input on TWO independently-initialised cil_db objects built
 *     from the exact same bytes (same bytes->cil_add_file mapping as the
 *     reference harness, so the seeded PoC is still valid).
 *
 * This exercises the region re-entrantly and lets us assert a metamorphic
 * relation that NO sanitizer checks:
 *
 *   [oracle:compile-determinism]
 *     cil_compile() of identical bytes on two fresh databases must return the
 *     same success/failure verdict. Any correct, side-effect-free-across-DBs
 *     implementation is deterministic given fixed options. A divergence means
 *     state leaked across the ownership boundary (e.g. a freed/aliased
 *     classperms list influenced verification of one run but not the other) --
 *     exactly the kind of lingering defect a symptom-only fix would leave.
 *
 * If the UAF is still live, ASan will fire inside either compile along a
 * freshly-constructed stack (second DB), which is itself a distinct witness
 * from the recorded one.
 */

static int compile_once(const uint8_t *data, size_t size, int *compiled)
{
	struct cil_db *db = NULL;
	int rc;

	*compiled = 0;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	rc = cil_add_file(db, "fuzz", data, size);
	if (rc != SEPOL_OK) {
		cil_db_destroy(&db);
		return rc;
	}

	rc = cil_compile(db);
	*compiled = (rc == SEPOL_OK);

	cil_db_destroy(&db);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	int compiled_a = 0, compiled_b = 0;
	int rc_a, rc_b;

	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/*
	 * Keep the reference harness's bytes->API mapping exactly: pass
	 * (data, size) straight into cil_add_file, no prefix, no re-encode.
	 * The seeded PoC therefore still drives verification through
	 * cil_compile -> cil_post_process -> cil_pre_verify ->
	 * __cil_verify_map_class -> hashtab_map -> __verify_map_perm_classperms
	 * -> __cil_verify_classperms.
	 */

	/* Run 1 on a fresh db. */
	rc_a = compile_once(data, size, &compiled_a);

	/* Run 2 on an independently-initialised db from the same bytes. */
	rc_b = compile_once(data, size, &compiled_b);

	/*
	 * Metamorphic / determinism oracle: identical bytes + identical options
	 * on two independent databases must agree on the compile verdict.
	 */
	if (compiled_a != compiled_b) {
		fprintf(stderr,
			"[oracle:compile-determinism] cil_compile verdict diverged "
			"for identical input on two fresh databases: "
			"run_a rc=%d compiled=%d, run_b rc=%d compiled=%d\n",
			rc_a, compiled_a, rc_b, compiled_b);
		abort();
	}

	return 0;
}