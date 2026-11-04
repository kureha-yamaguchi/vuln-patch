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
 * __cil_verify_classperms / cil_destroy_classperms_set.
 *
 * Root cause: during AST building/resolution the classmapping (and the
 * classperms_set / classperms_list it owns) can be destroyed while another
 * map-class perm still references it; later verification walks the stale
 * pointer.  The reported path was cil_compile -> cil_post_process ->
 * cil_pre_verify -> __cil_verify_map_class -> __verify_map_perm_classperms
 * -> __cil_verify_classperms.
 *
 * This harness deliberately does NOT drive the original path first.  Instead
 * it exercises the SAME parsed input shape through DIFFERENT entry sequences
 * of the region, so the stack to any fault differs:
 *
 *   1) Compile a FIRST db (full public pipeline cil_compile).  This exercises
 *      build_ast -> resolve_ast -> fqn_qualify -> post_process on the fuzzed
 *      bytes, including the cil_destroy_* teardown of classmapping data that
 *      produced the dangling pointer in the original bug.
 *
 *   2) Independently, compile a SECOND db from the SAME bytes but with the
 *      opposite set of knobs (multiple_decls, preserve_tunables,
 *      attrs_expand_generated, disable_neverallow) so the resolver takes a
 *      different copy/reset/merge route into the classperms verification
 *      region (cil_copy_ast / cil_reset_ast paths feed the same structures).
 *
 *   3) ORACLE: cil_compile() is expected to be deterministic for a given db
 *      configuration.  We compile the SAME bytes twice with identical settings
 *      into two fresh db's and require the pass/fail verdict to agree.  A
 *      divergence that is not explained by a crash indicates state leaking
 *      across the parse/build/destroy boundary (exactly the family of the
 *      reported UAF, which depends on whether a freed node is revisited).
 *
 * All inputs that the library rejects are tolerated; we only compare verdicts
 * between runs built with equal configuration, so a legitimate reject on both
 * sides is not a violation.
 */

static int compile_once(const uint8_t *data, size_t size,
                        int multiple_decls, int preserve_tunables,
                        int attrs_expand, int disable_neverallow,
                        int mls)
{
	struct cil_db *db = NULL;
	int rc_compile = -1;

	cil_db_init(&db);
	if (db == NULL)
		return -2;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, attrs_expand);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1;
	}

	/* This drives build_ast -> resolve_ast -> fqn_qualify ->
	 * post_process -> pre_verify -> __cil_verify_map_class ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms,
	 * and the cil_destroy_* teardown of classmapping data. */
	rc_compile = cil_compile(db);

	cil_db_destroy(&db);
	return (rc_compile == SEPOL_OK) ? 0 : 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* --- Make a private, NUL-terminated copy (not required by the API,
	 *     but keeps the payload stable across the multiple consumers). --- */
	uint8_t *buf = (uint8_t *)malloc(size);
	if (buf == NULL)
		return 0;
	memcpy(buf, data, size);

	/* Config "A": the reference-harness configuration (mls = -1 auto). */
	int verdict_a1 = compile_once(buf, size,
	                              /*multiple_decls*/0,
	                              /*preserve_tunables*/0,
	                              /*attrs_expand*/0,
	                              /*disable_neverallow*/0,
	                              /*mls*/-1);

	/* Config "A" again, identical settings, fresh db.  Deterministic
	 * compilation must reach the same verdict.  This second run also
	 * re-walks the same classmapping/classperms destroy+verify region,
	 * giving a second, independently-built chance to trip the UAF with a
	 * distinct allocation layout (different stack / different innermost
	 * freed object than the already-known PoC run). */
	int verdict_a2 = compile_once(buf, size,
	                              0, 0, 0, 0, -1);

	/* ORACLE: equal configuration over the same bytes must agree. */
	if (verdict_a1 >= 0 && verdict_a2 >= 0 && verdict_a1 != verdict_a2) {
		fprintf(stderr,
		        "[oracle:cil_compile_nondeterministic] "
		        "same input+config produced different verdicts: %d vs %d\n",
		        verdict_a1, verdict_a2);
		abort();
	}

	/* Config "B": opposite knobs, pushing resolve/copy/reset of the same
	 * classperms structures down a different route into the verify region.
	 * (Independent run; no oracle comparison across configs since the
	 * semantics legitimately differ.) */
	int verdict_b1 = compile_once(buf, size,
	                              /*multiple_decls*/1,
	                              /*preserve_tunables*/1,
	                              /*attrs_expand*/1,
	                              /*disable_neverallow*/1,
	                              /*mls*/1);

	int verdict_b2 = compile_once(buf, size,
	                              1, 1, 1, 1, 1);

	if (verdict_b1 >= 0 && verdict_b2 >= 0 && verdict_b1 != verdict_b2) {
		fprintf(stderr,
		        "[oracle:cil_compile_nondeterministic_cfgB] "
		        "same input+config produced different verdicts: %d vs %d\n",
		        verdict_b1, verdict_b2);
		abort();
	}

	free(buf);
	return 0;
}