#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-route harness for heap-use-after-free@__cil_verify_classperms.
 *
 * The accepted harnesses reach the vulnerable region exactly once, through
 * cil_compile() -> cil_post_process() -> cil_pre_verify() -> cil_tree_walk()
 * -> __cil_pre_verify_helper -> __cil_verify_map_class -> cil_symtab_map ->
 * hashtab_map -> __verify_map_perm_classperms -> __cil_verify_classperms.
 *
 * The root cause is that a classmapping's classperms list can be destroyed
 * while a map-class perm still references it, so the verification walk reads
 * freed memory.  This harness opens a DIFFERENT route into the same region:
 * it calls the public cil_post_process() entry point DIRECTLY and RE-ENTRANTLY
 * on an already-compiled db.  cil_compile() internally runs post-processing
 * once; invoking cil_post_process() again (and again) re-walks the AST through
 * cil_pre_verify/cil_symtab_map/hashtab_map/__cil_verify_map_class with the
 * post-db state already mutated by the first pass -- a re-entrant verification
 * path the single-shot harnesses never exercise.
 *
 * The bytes-to-API mapping for the main input is identical to the reference
 * harness (raw (data,size) handed to cil_add_file), so the recorded PoC stays
 * a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	enum cil_log_level log_level = CIL_ERR;
	int target = SEPOL_TARGET_SELINUX;
	int disable_dontaudit = 0;
	int multiple_decls = 0;
	int disable_neverallow = 0;
	int preserve_tunables = 0;
	int policyvers = POLICYDB_VERSION_MAX;
	int mls = -1;
	int attrs_expand_generated = 0;
	struct cil_db *db = NULL;

	if (size == 0)
		return 0;

	cil_set_log_level(log_level);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, policyvers);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/*
	 * Anchor: compile the PoC.  cil_compile() builds the AST, resolves it,
	 * qualifies names and runs cil_post_process() once internally -- this is
	 * where the original crash site lives.  Reaching here successfully means
	 * the db is in a fully post-processed state.
	 */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/*
	 * NEW ROUTE: drive the SAME parsed/compiled state back through the
	 * public cil_post_process() entry point directly, re-entering
	 * cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper ->
	 * __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms with the AST
	 * already mutated by the first post-process pass.  No accepted harness
	 * calls cil_post_process on an already-post-processed db, and none calls
	 * it re-entrantly.  Repeat a few times so stale classperms references
	 * left behind by any destroy/rebuild step are re-walked.
	 */
	{
		int reps;
		/* Use a couple of input bytes to vary the number of re-entrant
		 * verification passes the fuzzer can steer. */
		unsigned int want = 1u + (data[0] & 0x3u);
		for (reps = 0; (unsigned)reps < want; reps++) {
			int rc = cil_post_process(db);
			if (rc != SEPOL_OK)
				break;
		}
	}

exit:
	cil_db_destroy(&db);
	return 0;
}