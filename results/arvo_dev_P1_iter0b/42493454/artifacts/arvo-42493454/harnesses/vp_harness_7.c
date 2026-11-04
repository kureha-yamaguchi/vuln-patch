/*
 * Sibling-bug harness for the CIL classmapping/classperms use-after-free
 * root cause (frame __cil_verify_classperms, reached via cil_compile ->
 * cil_post_process -> cil_pre_verify -> ... -> __cil_verify_map_class).
 *
 * The ROOT CAUSE is lifetime/ownership: classperms attached to a
 * classmapping/map-perm are destroyed (cil_destroy_classperms_set /
 * _list / cil_destroy_classmapping, via cil_destroy_data in the AST
 * teardown) while the map class's perm symtab still references them, so
 * the pre-verify walk reads freed memory.
 *
 * Instead of re-walking the single cil_compile() path that the existing
 * set already covered (which just re-finds the recorded crash), this
 * harness drives the SAME input shape through a DIFFERENT call sequence:
 * it compiles the policy TWICE against two independently-initialized
 * cil_db instances built from the same bytes, interleaving the second
 * build's teardown with the first's lifetime. This exercises repeated /
 * re-entrant construction+destruction of the classmapping/classperms
 * object graph (the allocation/free site named in the report) rather
 * than a single linear pass, so a dangling reference that survives one
 * build's teardown and is touched during another build/verify surfaces
 * on a distinct stack.
 *
 * It also adds a tagged metamorphic oracle: compiling identical bytes
 * into two fresh databases must yield the same accept/reject decision.
 * Any correct implementation is deterministic here; a divergence
 * indicates reads of memory whose state depends on prior teardown
 * ordering (exactly the class of bug the root cause produces) and is
 * reported where no sanitizer would fire.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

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
 * Compile a fresh db from (data,size), returning the SEPOL_OK/SEPOL_ERR
 * result of cil_compile. The db pointer is returned via out so the
 * caller controls teardown ordering (that interleaving is the point).
 */
static int compile_fresh(const uint8_t *data, size_t size, struct cil_db **out)
{
	struct cil_db *db = make_db();
	int rc = SEPOL_ERR;

	*out = NULL;
	if (db == NULL)
		return SEPOL_ERR;

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return SEPOL_ERR;
	}

	rc = cil_compile(db);          /* -> cil_post_process -> cil_pre_verify -> __cil_verify_map_class */
	*out = db;                     /* keep db alive for caller-controlled teardown */
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	/* Keep the reference harness's bytes->API mapping exactly:
	 * (data,size) is handed verbatim to cil_add_file, no re-encoding,
	 * no length prefix. The recorded PoC remains a valid seed. */
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	struct cil_db *db_a = NULL;
	struct cil_db *db_b = NULL;

	/* First build: compile but DO NOT tear down yet. This leaves the
	 * first object graph (classmappings, classperms sets, map-class
	 * perm symtabs) fully alive. */
	int rc_a = compile_fresh(data, size, &db_a);

	/* Second build from the SAME bytes while the first is still live.
	 * Re-entrant construction + verify of the same classmapping shape
	 * drives the touched region (cil_tree_walk -> __cil_pre_verify_helper
	 * -> __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms) along a
	 * stack distinct from the single-compile path. */
	int rc_b = compile_fresh(data, size, &db_b);

	/* [oracle:cil-compile-determinism]
	 * Two independent databases built from byte-identical input must
	 * reach the same accept/reject verdict. CIL compilation has no
	 * nondeterministic inputs here (no RNG, no time, no shared mutable
	 * global policy state across db instances). A disagreement means the
	 * verdict depended on cross-build memory state -- precisely what a
	 * dangling classperms reference surviving one build's teardown and
	 * being observed by another would cause. Guard: only compare when
	 * both builds actually produced a db (construction itself succeeded),
	 * so inputs the parser legitimately rejected don't false-positive. */
	if (db_a != NULL && db_b != NULL) {
		int ok_a = (rc_a == SEPOL_OK);
		int ok_b = (rc_b == SEPOL_OK);
		if (ok_a != ok_b) {
			fprintf(stderr,
				"[oracle:cil-compile-determinism] identical input "
				"gave divergent cil_compile verdicts: first=%d second=%d\n",
				rc_a, rc_b);
			abort();
		}
	}

	/* Teardown in INTERLEAVED order: destroy the second db first, then
	 * re-verify-by-rewalk is implicit in the first's eventual destroy.
	 * Destroying db_b runs cil_destroy_classmapping ->
	 * cil_destroy_classperms_list/_set (the free site from the report).
	 * If that path ever frees shared structure still referenced by
	 * db_a's object graph, the subsequent db_a teardown reads freed
	 * memory on a distinct stack. */
	if (db_b != NULL)
		cil_db_destroy(&db_b);

	if (db_a != NULL) {
		/* Drive the first db through one more build-and-verify cycle's
		 * teardown path by destroying it after the sibling was freed,
		 * maximizing the chance a cross-graph dangling pointer is read. */
		cil_db_destroy(&db_a);
	}

	return 0;
}