#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-bug harness for the heap-use-after-free rooted in
 * __cil_verify_classperms reading a classperms set freed by
 * cil_destroy_classmapping (during AST destruction of a classmapping
 * whose map-class perms still reference it).
 *
 * Strategy that differs from the already-walked path:
 *   - Build TWO independent cil_db objects from the SAME fuzzed bytes.
 *   - Compile each independently.
 *   - Oracle [oracle:compile-determinism]: a correct, side-effect-free
 *     compiler must return the SAME verdict (SEPOL_OK vs error) for the
 *     same input. A stale pointer that is read after free (and whose
 *     slot may be reused differently between the two passes) can make
 *     the verifier accept in one pass and reject in the other -- a
 *     divergence no sanitizer flags on its own. This catches a fix that
 *     silences the UAF symptom but leaves the dangling reference in place.
 *
 *   - The first db is compiled first, so the recorded PoC still drives
 *     cil_compile -> cil_post_process -> cil_pre_verify -> ... ->
 *     __cil_verify_classperms exactly as the reference harness does,
 *     keeping the seed valid; the second compile provides the
 *     cross-check and a second entry into the same region.
 */

static int compile_once(const uint8_t *data, size_t size, int *compiled_ok)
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

	rc = cil_add_file(db, "fuzz", data, size);
	if (rc != SEPOL_OK) {
		cil_db_destroy(&db);
		*compiled_ok = -1; /* input rejected before compile */
		return rc;
	}

	rc = cil_compile(db);
	*compiled_ok = (rc == SEPOL_OK) ? 1 : 0;

	cil_db_destroy(&db);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	int ok_a = -2, ok_b = -2;

	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/*
	 * Make a private copy so both passes see identical bytes regardless
	 * of how cil_add_file treats the buffer. Do NOT re-encode: same
	 * bytes, same length, no prefix.
	 */
	uint8_t *copy = (uint8_t *)malloc(size);
	if (!copy)
		return 0;
	memcpy(copy, data, size);

	/* Pass A: anchors the known path (PoC drives it into the region). */
	compile_once(data, size, &ok_a);

	/* Pass B: same input shape, fresh db -- second entry into the
	 * verify/post-process region, and the cross-check source. */
	compile_once(copy, size, &ok_b);

	free(copy);

	/*
	 * Oracle: both passes derived from byte-identical input must agree
	 * on whether compilation succeeded. "input rejected pre-compile"
	 * (-1) is a legitimate verdict too and must be stable.
	 */
	if ((ok_a == 0 || ok_a == 1 || ok_a == -1) &&
	    (ok_b == 0 || ok_b == 1 || ok_b == -1)) {
		if (ok_a != ok_b) {
			fprintf(stderr,
				"[oracle:compile-determinism] cil_compile verdict "
				"diverged for identical input: passA=%d passB=%d\n",
				ok_a, ok_b);
			abort();
		}
	}

	return 0;
}