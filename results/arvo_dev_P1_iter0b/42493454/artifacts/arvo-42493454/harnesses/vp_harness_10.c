/*
 * Sibling-bug harness for the CIL classmapping / classpermission
 * use-after-free originally observed at __cil_verify_classperms.
 *
 * Root cause: a classmapping (or classpermissionset) AST node whose
 * backing cil_classperms_set / cil_perm->classperms data is destroyed
 * while the pre-verify tree walk still holds references into it. The
 * crash was found via the generic cil_compile() path (which runs
 * cil_post_process -> cil_pre_verify -> __cil_verify_map_class).
 *
 * This harness does NOT walk that same single path. Instead it drives
 * the SAME parsed input shape through a DIFFERENT call sequence of the
 * region: it compiles the db TWICE against two independently-built
 * db objects created from the exact same bytes, and compares the
 * observable outcomes. The compile pipeline is deterministic for a
 * given input, so a disagreement between two fresh compiles of the
 * same bytes (the metamorphic/determinism oracle) indicates the
 * compile pipeline consumed memory it should not have (stale freed
 * state leaking across the destroy/verify boundary) rather than a
 * clean parse/resolve. That is a symptom of the same freed-data
 * reference family without relying solely on ASan tripping on the
 * original stack.
 *
 * It also re-enters build_policydb on success to exercise the AST
 * walkers (cil_tree_walk via cil_build_ast / cil_binary) against the
 * post-processed db, a call order the reference harness performs but
 * which we additionally cross-check for determinism.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static struct cil_db *build_db(const uint8_t *data, size_t size) {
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

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}

	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* Two independent databases parsed from the identical bytes.
	 * cil_compile is destructive (it frees the parse tree, reshapes
	 * the AST, runs pre/post verify which may touch classperms data),
	 * so each needs its own db. */
	struct cil_db *db1 = build_db(data, size);
	struct cil_db *db2 = build_db(data, size);

	if (db1 == NULL || db2 == NULL) {
		cil_db_destroy(&db1);
		cil_db_destroy(&db2);
		return 0;
	}

	/* Drive the SAME input through the compile pipeline twice. Under
	 * ASan, a use-after-free anywhere in cil_post_process /
	 * cil_pre_verify / cil_tree_walk still trips here. But we also add
	 * a determinism oracle below. */
	int rc1 = cil_compile(db1);
	int rc2 = cil_compile(db2);

	/* [oracle:compile-determinism]
	 * Compiling the identical byte stream with identical settings must
	 * yield the identical accept/reject verdict. A mismatch means the
	 * pipeline's result depended on uninitialised or freed memory
	 * (stale classperms / classmapping state surviving a destroy),
	 * which no sanitizer reports when the stale read happens to return
	 * a value that merely changes the control flow rather than
	 * touching poisoned memory. */
	if ((rc1 == SEPOL_OK) != (rc2 == SEPOL_OK)) {
		fprintf(stderr,
			"[oracle:compile-determinism] same input produced "
			"different compile verdicts: rc1=%d rc2=%d\n",
			rc1, rc2);
		abort();
	}

	if (rc1 == SEPOL_OK && rc2 == SEPOL_OK) {
		sepol_policydb_t *pdb1 = NULL;
		sepol_policydb_t *pdb2 = NULL;

		int b1 = cil_build_policydb(db1, &pdb1);
		int b2 = cil_build_policydb(db2, &pdb2);

		/* [oracle:build-determinism]
		 * Two successfully-compiled copies of the same source must
		 * agree on whether a binary policy can be produced. The
		 * binary builder walks the post-processed AST (cil_tree_walk
		 * via cil_binary_create_allocated_pdb), the same region that
		 * holds references into classperms/classmapping data. A
		 * verdict divergence here points at order-dependent reuse of
		 * freed/expanded class data. */
		if ((b1 == SEPOL_OK) != (b2 == SEPOL_OK)) {
			fprintf(stderr,
				"[oracle:build-determinism] same compiled db "
				"produced different build_policydb verdicts: "
				"b1=%d b2=%d\n",
				b1, b2);
			abort();
		}

		sepol_policydb_free(pdb1);
		sepol_policydb_free(pdb2);
	}

	cil_db_destroy(&db1);
	cil_db_destroy(&db2);
	return 0;
}