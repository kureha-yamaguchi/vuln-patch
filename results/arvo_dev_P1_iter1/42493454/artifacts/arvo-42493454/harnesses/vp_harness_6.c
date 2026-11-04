/*
 * Sibling-bug harness for the CIL classpermission use-after-free root cause.
 *
 * Root cause (from the crash report): __cil_verify_classperms walks a
 * cil_classperms_set's ->set (a cil_classpermission) and the ->classperms
 * list of map-class permissions during cil_pre_verify (inside cil_post_process,
 * inside cil_compile).  The classmapping / classpermissionset data that these
 * verify routines dereference can have been destroyed earlier (freed in
 * cil_destroy_classperms_set via cil_destroy_classmapping), yet the verify
 * walk still references it -> heap-use-after-free at __cil_verify_classperms.
 *
 * The already-walked path drives the PoC straight through cil_compile() once,
 * reaching the UAF the moment pre-verify runs.  That re-finds the known crash.
 *
 * This harness instead:
 *   (1) EXPLORES BEFORE ANCHORING: it compiles the SAME input twice on two
 *       independent cil_db objects.  The first compile exercises the whole
 *       build/resolve/post pipeline (cil_build_ast, cil_resolve_ast,
 *       cil_fqn_qualify, cil_post_process -> cil_pre_verify -> the verify
 *       region) and, on a *fixed* build where the UAF is gone, runs to
 *       completion.  Only after that does it drive the second db -- so on the
 *       fixed build the fuzzer gains coverage of binary emission paths
 *       (cil_build_policydb -> cil_binary_create_allocated_pdb, etc.) that the
 *       plain harness never reaches because compile #1 crashed.
 *
 *   (2) Adds a tagged metamorphic ORACLE that no sanitizer performs:
 *       compiling the exact same bytes twice, under identical settings, MUST
 *       yield the same accept/reject decision.  Any correct implementation is
 *       deterministic for a fixed input and fixed options; if compile #1 and
 *       compile #2 disagree on success/failure, something stateful (a dangling
 *       pointer read that happens to survive, a freed-memory-dependent branch,
 *       global state leaking between runs) is in play -- exactly the class of
 *       fragility the UAF root cause lives in.  This catches a fix that merely
 *       suppressed the crash symptom while leaving behavior non-deterministic.
 *
 *   (3) Also cross-checks that if compile succeeds, cil_build_policydb must
 *       also agree across the two runs.
 */

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a db configured exactly like the reference harness. */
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
 * Run one full pipeline on a fresh db built from (data,size).
 * Returns:
 *   0  -> compile failed (rejected input)
 *   1  -> compile succeeded, build_policydb failed
 *   2  -> compile succeeded, build_policydb succeeded
 *  -1  -> infrastructure failure (db/add_file) -- caller should ignore
 */
static int run_pipeline(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int result = -1;

	db = make_db();
	if (db == NULL)
		goto out;

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		result = -1;
		goto out;
	}

	/* This is the anchored call: cil_compile -> cil_post_process ->
	 * cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper ->
	 * __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms (crash site). */
	if (cil_compile(db) != SEPOL_OK) {
		result = 0;
		goto out;
	}

	/* Compile accepted -> drive deeper (binary creation path). */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK) {
		result = 1;
		goto out;
	}

	result = 2;

out:
	cil_db_destroy(&db);
	if (pdb != NULL)
		sepol_policydb_free(pdb);
	return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/*
	 * First run: full pipeline.  On the vulnerable build the known UAF
	 * fires here for the PoC and we stop.  On a fixed build it completes and
	 * the fuzzer gets coverage of the resolve/post/binary region.
	 */
	int r1 = run_pipeline(data, size);
	if (r1 < 0)
		return 0; /* input not even accepted by add_file; nothing to compare */

	/*
	 * Second run on an independent db with the identical bytes.  Reaches the
	 * same verify region a second time (different object, same path) and
	 * feeds the determinism oracle.
	 */
	int r2 = run_pipeline(data, size);
	if (r2 < 0)
		return 0;

	/*
	 * ORACLE: deterministic acceptance.  Any correct, side-effect-free
	 * compiler must make the same accept/reject decision for identical input
	 * and identical options.  A disagreement means compilation consulted
	 * state that differs between runs -- the signature of a dangling/freed
	 * pointer read that merely failed to trip ASan, or leaked global state.
	 */
	int accept1 = (r1 >= 1);
	int accept2 = (r2 >= 1);
	if (accept1 != accept2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical input gave "
			"different compile outcomes: run1=%d run2=%d\n", r1, r2);
		abort();
	}

	/*
	 * ORACLE: if accepted, the downstream binary-build decision must also be
	 * stable across runs.  Divergence here points at state surviving between
	 * compilations of the same policy.
	 */
	if (accept1 && accept2 && r1 != r2) {
		fprintf(stderr,
			"[oracle:cil_build_policydb_determinism] identical input "
			"gave different build_policydb outcomes: run1=%d run2=%d\n",
			r1, r2);
		abort();
	}

	return 0;
}