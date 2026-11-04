#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-bug probe for the heap-use-after-free in __cil_verify_classperms.
 *
 * Root cause: during cil_post_process()->cil_pre_verify() the class/map
 * verification walk (__cil_verify_map_class -> __verify_map_perm_classperms
 * -> __cil_verify_classperms) follows classperms/classperms_set pointers that
 * may already have been freed by cil_destroy_classperms_set during AST
 * teardown of overlapping / duplicated classmapping declarations.
 *
 * We keep the reference harness's exact bytes->API mapping (cil_add_file with
 * the raw (data,size) buffer) so the recorded PoC remains a valid seed, and
 * reach the SAME verification region via cil_compile().
 *
 * New evidence (distinct from the already-found UAF crash): a determinism
 * oracle. Compiling the identical source through two independent, freshly
 * initialised cil_db instances must yield the same verification verdict.
 * Any correct implementation is deterministic here; a divergence (one run
 * succeeds, the other fails) exposes state that outlives its owner -- exactly
 * the flavour of bug the UAF stems from -- even if a fix suppressed the ASan
 * symptom without restoring determinism.
 */

static int compile_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);           /* allow duplicate decls to
	                                            exercise overlapping
	                                            classmapping teardown paths */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1; /* parse rejected; not an interesting divergence */
	}

	/* cil_compile() drives cil_post_process -> cil_pre_verify -> the
	 * __cil_verify_classperms region named in the crash report. */
	int rc = cil_compile(db);

	cil_db_destroy(&db);

	return (rc == SEPOL_OK) ? 1 : 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	/* Run A: anchor path -- same input shape as the reference harness. */
	int a = compile_once(data, size);

	/* If parsing was rejected in run A, nothing deterministic to compare. */
	if (a < 0)
		return 0;

	/* Run B: identical bytes, independent db/state. */
	int b = compile_once(data, size);

	if (b < 0) {
		/* Same bytes parsed the first time but not the second: the
		 * parser/compiler left global or cross-instance state behind.
		 * No sanitizer flags this. */
		fprintf(stderr,
		    "[oracle:cil_compile_determinism] identical input parsed "
		    "in run A (verdict=%d) but was REJECTED at parse in run B\n",
		    a);
		abort();
	}

	if (a != b) {
		fprintf(stderr,
		    "[oracle:cil_compile_determinism] cil_compile verdict "
		    "diverged for identical input: runA=%d runB=%d\n", a, b);
		abort();
	}

	return 0;
}