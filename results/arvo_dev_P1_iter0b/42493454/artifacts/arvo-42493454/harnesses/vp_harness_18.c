/*
 * Sibling-bug harness for the heap-use-after-free rooted in classmapping /
 * classpermission destruction vs. later use during cil_pre_verify's map-class
 * verification (__cil_verify_classperms).
 *
 * ROOT CAUSE (from the crash report): a cil_classperms_set / classpermission
 * referenced by a map-class permission's classperms list is destroyed (via
 * cil_destroy_classmapping -> cil_destroy_classperms_list ->
 * cil_destroy_classperms_set) while a classmapping still holds a pointer that
 * __cil_verify_classperms later dereferences. The lifetime assumption those
 * frames make -- "every classperms referenced by a verified map perm is still
 * alive" -- is what the PoC violates.
 *
 * STRATEGY to add NEW evidence instead of re-finding the same crash along the
 * same stack:
 *
 *   - Anchor: keep the reference harness's exact bytes->API mapping
 *     (cil_add_file(db, "fuzz", data, size) then cil_compile). The recorded
 *     PoC therefore remains a valid seed and the fuzzer can mutate around it.
 *
 *   - Diverge: compile the SAME parsed input TWICE into two independent
 *     cil_db instances. The first compile exercises the normal path; the
 *     second compile of a freshly-parsed copy of the identical bytes must
 *     reach the same verdict. A correct, lifetime-clean implementation is
 *     deterministic: parsing+compiling identical bytes yields the same
 *     success/failure outcome regardless of how many times it has been run.
 *     If the two disagree, some global/shared or stale-pointer state leaked
 *     between runs -- a sibling of the use-after-free lifetime bug that a
 *     single-shot sanitizer run would not report. [oracle:compile-determinism]
 *
 *   - This routes the input through cil_compile -> cil_post_process ->
 *     cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper ->
 *     __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
 *     __verify_map_perm_classperms -> __cil_verify_classperms, i.e. the
 *     crash region, via a differently-ordered call sequence (two DBs built
 *     and verified in succession, second freed first), so any dangling
 *     reference manifests on a distinct stack.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static struct cil_db *build_and_compile(const uint8_t *data, size_t size,
                                        int *compiled)
{
	struct cil_db *db = NULL;

	*compiled = 0;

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

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		return db;

	if (cil_compile(db) == SEPOL_OK)
		*compiled = 1;

	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db1 = NULL;
	struct cil_db *db2 = NULL;
	int compiled1 = 0;
	int compiled2 = 0;

	cil_set_log_level(CIL_ERR);

	/* First independent compile of the (possibly mutated) PoC bytes. */
	db1 = build_and_compile(data, size, &compiled1);

	/*
	 * Second independent compile of the SAME bytes in a fresh db.
	 * The two instances never share allocations; a correct library must
	 * reach the same verdict for identical input both times.
	 */
	db2 = build_and_compile(data, size, &compiled2);

	/*
	 * [oracle:compile-determinism]
	 * Guard: only assert when BOTH databases were at least constructed and
	 * accepted the file (so we compare two genuine compile attempts, not a
	 * parse failure vs. a compile). Disagreement here means compiling the
	 * exact same input twice produced different outcomes -- the only ways
	 * that happens are leaked global state or a stale/dangling pointer
	 * surviving across runs, the same lifetime defect class as the reported
	 * use-after-free, but caught as a logic divergence rather than a crash.
	 */
	if (db1 != NULL && db2 != NULL) {
		if (compiled1 != compiled2) {
			fprintf(stderr,
			        "[oracle:compile-determinism] identical input "
			        "compiled with differing success: run1=%d run2=%d\n",
			        compiled1, compiled2);
			/* Free before abort so leak detectors stay quiet. */
			cil_db_destroy(&db1);
			cil_db_destroy(&db2);
			abort();
		}
	}

	/*
	 * Teardown ordering deliberately differs from the reference harness:
	 * destroy the SECOND db first, then the first. If verification left a
	 * cross-structure dangling reference (the root-cause pattern), freeing
	 * in this order surfaces it on a distinct stack from the original PoC.
	 */
	cil_db_destroy(&db2);
	cil_db_destroy(&db1);

	return 0;
}