#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Root cause under study (OSS-Fuzz UAF @ __cil_verify_classperms):
 * the pre-verify tree walk (cil_compile -> cil_post_process -> cil_pre_verify
 * -> cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class ->
 * cil_symtab_map/hashtab_map -> __verify_map_perm_classperms ->
 * __cil_verify_classperms) reads classperms lists whose backing storage was
 * freed by cil_destroy_classmapping / cil_destroy_classperms_set.
 *
 * The underlying assumption: AST data reachable during the verify walk stays
 * alive and consistent for the duration of the walk, and compilation of a
 * fixed byte input is a deterministic, pure function of those bytes.
 *
 * This harness keeps the PoC bytes-to-API mapping (cil_add_file(data,size))
 * but drives the SAME input through TWO independent cil_db instances and
 * compares the outcomes. A correct (and correctly-fixed) implementation must
 * compile identical bytes to identical result codes, regardless of a fresh
 * second instance. A divergence means compilation depends on freed/shared
 * state or otherwise mutates global state across runs -- a sibling of the
 * same root cause that a mere "don't-free-early" patch could mask.
 */

static int compile_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	int rc;

	cil_db_init(&db);
	if (db == NULL)
		return -1000;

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
		return -1; /* add_file failure bucket */
	}

	/* This is the call that walks into the verify region. */
	rc = cil_compile(db);

	cil_db_destroy(&db);

	/* Normalise: we only care OK vs not-OK for the determinism oracle,
	 * since different non-OK codes may legitimately arise from freed-path
	 * ordering; but OK-vs-not-OK must be stable for identical bytes. */
	return (rc == SEPOL_OK) ? 0 : 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	enum cil_log_level log_level = CIL_ERR;

	cil_set_log_level(log_level);

	if (size == 0)
		return 0;

	/* First compile: anchors on the recorded PoC and walks the verify
	 * region exactly as the reference harness would (this is where the
	 * original UAF can surface -- ASan ground truth stays intact). */
	int r1 = compile_once(data, size);

	/* If add_file rejected the input, there's nothing to compare. */
	if (r1 == -1)
		return 0;

	/* Second compile on a brand-new db with the SAME bytes. A pure
	 * compiler must reach the same OK/not-OK verdict. If the first run
	 * left any process-global state corrupted (e.g. via use of freed
	 * shared classperms data during the verify walk) the second run can
	 * diverge or crash on a different innermost frame. */
	int r2 = compile_once(data, size);

	if (r2 == -1) {
		/* Input was accepted the first time but rejected at add_file
		 * the second time: add_file is not supposed to depend on prior
		 * compilation state. */
		fprintf(stderr,
			"[oracle:cil_compile_determinism] cil_add_file accepted then rejected identical bytes\n");
		abort();
	}

	if (r1 != r2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] cil_compile returned %d then %d for identical input bytes\n",
			r1, r2);
		abort();
	}

	/* Third compile to amplify any state-leak that only manifests after
	 * two prior runs (re-entrant use of the verify region). */
	int r3 = compile_once(data, size);
	if (r3 != -1 && r3 != r1) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] cil_compile verdict drifted across repeats: %d vs %d\n",
			r1, r3);
		abort();
	}

	return 0;
}