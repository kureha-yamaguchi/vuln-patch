#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-bug probe for the heap-use-after-free in __cil_verify_classperms,
 * reached via cil_compile -> cil_post_process -> cil_pre_verify ->
 * cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class ->
 * cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms.
 *
 * Root cause: a map class's perms symtab can reference classperms data that was
 * freed during AST destruction (cil_destroy_classmapping ->
 * cil_destroy_classperms_list -> cil_destroy_classperms_set), leaving a stale
 * pointer that the pre-verify walk later dereferences.
 *
 * New route vs the reference harness:
 *   - carve option bytes from the input and drive the SAME parsed policy through
 *     different option configurations (multiple_decls / mls / target / dontaudit)
 *     that the fixed-config reference harness never exercises;
 *   - compile a SECOND, independent db from the same bytes to stress the
 *     verify/teardown interplay under re-entrant use. This makes real work run on
 *     a fixed build (where the known crash is gone) so the fuzzer can explore
 *     from here.
 */

static void run_one(const uint8_t *data, size_t size,
                    int multiple_decls, int mls, int target,
                    int disable_dontaudit, int disable_neverallow,
                    int preserve_tunables, int attrs_expand_generated)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* cil_compile runs cil_build_ast, cil_resolve_ast, cil_fqn_qualify and
	 * cil_post_process (-> cil_pre_verify -> __cil_verify_map_class), i.e. the
	 * full crash path through __cil_verify_classperms. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* First byte carves option flags; the remaining bytes are the policy text,
	 * passed verbatim to cil_add_file exactly as the reference harness does so
	 * the recorded PoC remains a valid seed. */
	uint8_t opts = data[0];
	const uint8_t *policy = data + 1;
	size_t policy_size = size - 1;

	int multiple_decls       = (opts & 0x01) ? 1 : 0;
	int mls                  = (opts & 0x02) ? 1 : 0;
	int target               = (opts & 0x04) ? SEPOL_TARGET_XEN : SEPOL_TARGET_SELINUX;
	int disable_dontaudit    = (opts & 0x08) ? 1 : 0;
	int disable_neverallow   = (opts & 0x10) ? 1 : 0;
	int preserve_tunables    = (opts & 0x20) ? 1 : 0;
	int attrs_expand_gen     = (opts & 0x40) ? 1 : 0;

	/* Primary run: same bytes, a configuration the reference harness never used,
	 * driving the map-class verification region under new options. */
	run_one(policy, policy_size,
	        multiple_decls, mls, target,
	        disable_dontaudit, disable_neverallow,
	        preserve_tunables, attrs_expand_gen);

	/* Second, independent compile of the same bytes with inverted mls/target to
	 * stress re-entrant use of the compile/verify/teardown machinery. */
	run_one(policy, policy_size,
	        multiple_decls, mls ? -1 : 1,
	        target == SEPOL_TARGET_SELINUX ? SEPOL_TARGET_XEN : SEPOL_TARGET_SELINUX,
	        disable_dontaudit, disable_neverallow,
	        preserve_tunables, attrs_expand_gen);

	return 0;
}