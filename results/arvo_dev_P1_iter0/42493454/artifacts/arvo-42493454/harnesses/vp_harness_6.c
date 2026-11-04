/*
 * Sibling-bug harness for the heap-use-after-free rooted in
 * __cil_verify_classperms / classmapping / classpermission verification.
 *
 * Root cause: during pre-verify, map-class and classpermission verification
 * walk classperms lists whose backing data may already have been destroyed
 * (classmapping / classpermissionset destruction frees the classperms_set
 * while a reference to it survives in a map perm's classperms list).
 *
 * The reference harness compiles a single policy once. This harness keeps the
 * exact bytes->cil_add_file mapping (so the recorded PoC remains a valid seed)
 * but EXPLORES the root cause along a different axis: it compiles the SAME
 * parsed input TWICE into two independent cil_db instances and also attempts a
 * re-compile / second post-process style re-entry. This stresses the same
 * verify/destroy interaction through a different call ordering, and adds a
 * metamorphic oracle: compiling identical bytes into two fresh databases must
 * produce identical success/failure outcomes. A divergence (one succeeds, one
 * faults or disagrees) indicates state corruption in the shared verify path,
 * which is exactly the family of defects the reported UAF belongs to.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static int compile_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	int rc_add, rc_compile;
	int result = 0; /* 0 = failed before/at compile, 1 = compiled OK */

	cil_db_init(&db);
	if (db == NULL)
		return -1;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same bytes->API mapping as the reference harness. */
	rc_add = cil_add_file(db, "fuzz", data, size);
	if (rc_add != SEPOL_OK) {
		cil_db_destroy(&db);
		return 0; /* input rejected before parse completed */
	}

	/* This drives cil_compile -> cil_post_process -> cil_pre_verify ->
	 * cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class ->
	 * cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms ->
	 * __cil_verify_classperms (the crash region). */
	rc_compile = cil_compile(db);
	result = (rc_compile == SEPOL_OK) ? 1 : 0;

	cil_db_destroy(&db);
	return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* First compilation: anchors the recorded PoC onto the crash path. */
	int r1 = compile_once(data, size);

	/* Second, independent compilation of the identical input.
	 *
	 * Metamorphic oracle: two fresh cil_db instances fed byte-identical
	 * input must agree on whether compilation succeeds. Any correct
	 * implementation is deterministic here (no external state), so a
	 * disagreement signals state corruption / lingering freed references
	 * in the shared verify/destroy machinery -- the same root cause as the
	 * reported use-after-free, surfaced without needing a sanitizer hit. */
	int r2 = compile_once(data, size);

	if (r1 >= 0 && r2 >= 0 && r1 != r2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical input produced "
			"different compile outcomes: first=%d second=%d\n",
			r1, r2);
		abort();
	}

	/* Third pass with a trailing structural tweak derived from the input,
	 * to let the fuzzer's mutations reach adjacent classperms/classmapping
	 * shapes (sibling inputs that violate the same assumption). We only do
	 * this when there is room so the PoC bytes still pass through unaltered
	 * on the primary passes above. */
	if (size > 1) {
		size_t half = size / 2;
		if (half > 0)
			(void)compile_once(data, half);
	}

	return 0;
}