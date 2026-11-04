#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-route harness for the heap-use-after-free rooted in
 * cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper ->
 * __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
 * __verify_map_perm_classperms -> __cil_verify_classperms, where a
 * classmapping's classperms list has already been destroyed.
 *
 * New route vs the accepted single-file harness:
 *   - the input is split into TWO fragments and added with two separate
 *     cil_add_file() calls, so cil_build_ast / cil_resolve_ast / cil_post_process
 *     run over a MERGED AST assembled from distinct source files. The map-class
 *     verification therefore walks a tree shape the single-file route never
 *     produces (cross-file classmapping / classpermission references), reaching
 *     the same verifier frames along a different build/resolve call sequence.
 */

static void run_compile(int split_at,
                        const uint8_t *data, size_t size,
                        int disable_dontaudit,
                        int multiple_decls,
                        int disable_neverallow,
                        int preserve_tunables,
                        int mls)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (split_at > 0 && (size_t)split_at < size) {
		/* First fragment as one file. */
		if (cil_add_file(db, "frag_a",
		                 data, (size_t)split_at) != SEPOL_OK)
			goto exit;
		/* Second fragment as a separate file -> merged AST. */
		if (cil_add_file(db, "frag_b",
		                 data + split_at, size - (size_t)split_at) != SEPOL_OK)
			goto exit;
	} else {
		if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
			goto exit;
	}

	/* Drives cil_build_ast -> cil_resolve_ast -> cil_post_process ->
	 * cil_pre_verify -> cil_tree_walk -> __cil_verify_map_class ->
	 * __cil_verify_classperms over the merged tree. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* Carve option/split control from the input tail so the PoC bytes that
	 * form the policy text remain intact as the anchored content. We derive
	 * a split offset from the last byte; this keeps the whole buffer as the
	 * payload (no length prefix, no re-encoding) while letting mutations
	 * explore cross-file merge boundaries. */
	uint8_t ctrl = data[size - 1];
	int disable_dontaudit = (ctrl >> 0) & 1;
	int multiple_decls    = (ctrl >> 1) & 1;
	int disable_neverallow= (ctrl >> 2) & 1;
	int preserve_tunables = (ctrl >> 3) & 1;
	int mls               = ((ctrl >> 4) & 1) ? 1 : -1;

	/* Primary anchor: the merged / two-file route. Split roughly in the
	 * middle so both fragments are non-trivial; the seed PoC flows through
	 * this and reaches the verifier along the new build sequence. */
	int split_at = (int)(size / 2);
	if (split_at < 1)
		split_at = -1;

	run_compile(split_at, data, size,
	            disable_dontaudit, multiple_decls,
	            disable_neverallow, preserve_tunables, mls);

	/* Secondary: feed the same bytes as a single file but with the inverted
	 * option set, to exercise verification with multiple_decls toggled,
	 * which changes how duplicate classmapping/classpermission symbols are
	 * merged into the symtab the map-class verifier walks. */
	run_compile(-1, data, size,
	            !disable_dontaudit, !multiple_decls,
	            !disable_neverallow, !preserve_tunables, -mls);

	return 0;
}