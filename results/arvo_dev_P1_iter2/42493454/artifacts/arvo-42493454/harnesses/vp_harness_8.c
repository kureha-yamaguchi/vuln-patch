#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-bug harness for the heap-use-after-free in __cil_verify_classperms.
 *
 * Root cause: during post-process verification, __cil_verify_map_class walks a
 * map class's perm symtab and, for each cil_perm, dereferences cmp->classperms.
 * Those classperms can belong to a classmapping that was already destroyed
 * (cil_destroy_classmapping -> cil_destroy_classperms_list), leaving a dangling
 * pointer that __cil_verify_classperms reads.
 *
 * The accepted harness reaches this via a single cil_add_file + cil_compile.
 * This harness opens a DIFFERENT route into the same region:
 *   - it splits the fuzzed bytes across TWO cil_add_file calls, so the parse
 *     tree (and therefore cil_build_ast's merge / destroy ordering of
 *     classmapping and map-class subtrees) is assembled differently;
 *   - after cil_compile (which runs cil_post_process -> cil_pre_verify ->
 *     __cil_verify_map_class), it continues into cil_build_policydb, driving
 *     cil_binary_create_allocated_pdb -> cil_tree_walk, an uncovered route
 *     that re-walks the same (possibly stale) class/perm structures.
 */

static void configure_db(struct cil_db *db, const uint8_t *opt)
{
	cil_set_disable_dontaudit(db, opt[0] & 1);
	cil_set_multiple_decls(db, (opt[0] >> 1) & 1);
	cil_set_disable_neverallow(db, (opt[0] >> 2) & 1);
	cil_set_preserve_tunables(db, (opt[0] >> 3) & 1);
	cil_set_mls(db, ((opt[0] >> 4) & 1) ? 1 : -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, (opt[0] >> 5) & 1);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 2)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* Use the first byte to choose a split point for the payload, so the
	 * same bytes are presented to the AST builder as two separate source
	 * files. The remainder is the real CIL payload (the recorded PoC maps
	 * straight through as a single file when the split lands at the end). */
	const uint8_t *opt = data;
	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	size_t split = ((size_t)opt[0] * 7u) % (payload_len + 1);

	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return 0;

	configure_db(db, opt);

	/* First fragment. */
	if (split > 0) {
		if (cil_add_file(db, "fuzz_a", payload, split) != SEPOL_OK)
			goto exit;
	}

	/* Second fragment (the rest). When split == 0 this is the whole PoC,
	 * preserving the reference harness's bytes-to-API mapping. */
	if (cil_add_file(db, "fuzz_b", payload + split, payload_len - split) != SEPOL_OK)
		goto exit;

	/* cil_compile runs cil_post_process -> cil_pre_verify ->
	 * __cil_verify_map_class -> __verify_map_perm_classperms ->
	 * __cil_verify_classperms (the anchored crash site). */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* New route: on a fixed build we get here and drive the same compiled
	 * state deeper, through cil_binary_create_allocated_pdb -> cil_tree_walk,
	 * which re-walks the class/perm structures that the verifier touched. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	return 0;
}