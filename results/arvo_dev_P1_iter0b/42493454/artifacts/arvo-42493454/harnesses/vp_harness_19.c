/*
 * Sibling-bug harness for the CIL classmapping/classperms use-after-free.
 *
 * ROOT CAUSE (from the crash report): __cil_verify_classperms walks a
 * cil_perm->classperms list that belongs to a classmapping subtree which was
 * already destroyed (cil_destroy_classperms_set at build_ast.c:710). The
 * verify pass in cil_post_process iterates the map-class perm symtab via
 * hashtab_map and dereferences freed cil_classperms/cil_perm memory. The
 * assumption violated: by the time cil_pre_verify runs, every classperms
 * reference reachable from a map class still points at live data.
 *
 * This set already found the heap-use-after-free along the direct
 * cil_compile() path (the reference harness). To add NEW evidence without
 * re-walking that path first, this harness:
 *
 *   1) Keeps the PoC bytes-to-API mapping EXACTLY (cil_add_file(db,...,data,size))
 *      so the seed stays valid.
 *
 *   2) Compiles the SAME source TWICE into two independent cil_db objects and
 *      checks a metamorphic DETERMINISM relation that no sanitizer performs:
 *      compiling identical input into two fresh databases must yield the same
 *      success/failure verdict. A fix that merely papers over the dangling
 *      reference (e.g. by freeing-then-sometimes-reading memory depending on
 *      allocator reuse) can make the verify verdict depend on heap state,
 *      which this oracle catches. Differing verdicts => [oracle:compile-determinism].
 *
 *   3) Drives the second instance further (cil_build_policydb) to exercise the
 *      post-db / binary path with the same parsed state, giving the fuzzer a
 *      different downstream call sequence over the same region.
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

/*
 * Compile a fresh copy of the input. Returns:
 *   -2  db alloc failure
 *   -1  cil_add_file failed (input not accepted as a buffer at all)
 *    0  cil_compile failed (rejected during build/resolve/verify)
 *    1  cil_compile succeeded
 * On success, *out_db is handed back live so the caller can drive it further.
 */
static int compile_copy(const uint8_t *data, size_t size, struct cil_db **out_db)
{
	struct cil_db *db = make_db();
	if (db == NULL) {
		*out_db = NULL;
		return -2;
	}

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		*out_db = NULL;
		return -1;
	}

	if (cil_compile(db) != SEPOL_OK) {
		cil_db_destroy(&db);
		*out_db = NULL;
		return 0;
	}

	*out_db = db;
	return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	struct cil_db *db_a = NULL;
	struct cil_db *db_b = NULL;

	/* Pass 1: anchors the recorded PoC through cil_compile -> cil_post_process
	 * -> cil_pre_verify -> __cil_verify_map_class -> __cil_verify_classperms. */
	int ra = compile_copy(data, size, &db_a);

	/* Pass 2: identical bytes, independent fresh db. */
	int rb = compile_copy(data, size, &db_b);

	/* ---- metamorphic determinism oracle ----
	 * Only compare the two "did the compile pipeline accept the policy?"
	 * verdicts when BOTH runs got past cil_add_file (i.e. the bytes form a
	 * buffer the parser was willing to attempt). cil_add_file failure is a
	 * pure input-shape rejection and is deterministic/uninteresting here.
	 * A correct implementation must reach the same verify verdict for
	 * byte-identical input; a divergence means verification depended on heap
	 * state (classic symptom of reading freed-then-reused memory). */
	if (ra >= 0 && rb >= 0 && ra != rb) {
		fprintf(stderr,
			"[oracle:compile-determinism] identical input produced "
			"different cil_compile verdicts: %d vs %d\n", ra, rb);
		fflush(stderr);
		abort();
	}

	/* Drive the surviving instance(s) deeper to exercise the post-db /
	 * binary path over the same parsed/verified state with a call sequence
	 * the reference harness does make but seed it from the second copy so
	 * ordering differs. */
	if (db_b != NULL) {
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db_b, &pdb) == SEPOL_OK && pdb != NULL) {
			/* Round-trip through optimize to touch more of the pdb. */
			sepol_policydb_optimize(pdb);
		}
		sepol_policydb_free(pdb);
	}

	if (db_a != NULL) {
		sepol_policydb_t *pdb2 = NULL;
		if (cil_build_policydb(db_a, &pdb2) == SEPOL_OK && pdb2 != NULL) {
			sepol_policydb_optimize(pdb2);
		}
		sepol_policydb_free(pdb2);
	}

	if (db_a != NULL)
		cil_db_destroy(&db_a);
	if (db_b != NULL)
		cil_db_destroy(&db_b);

	return 0;
}