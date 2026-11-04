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
 * __cil_verify_classperms (reached via cil_pre_verify -> cil_tree_walk ->
 * __cil_pre_verify_helper -> __cil_verify_map_class -> cil_symtab_map ->
 * hashtab_map -> __verify_map_perm_classperms).
 *
 * The accepted set reaches that region only through the FIRST verify pass
 * performed inside cil_compile()'s internal cil_post_process().
 *
 * NEW ROUTE: after a successful cil_compile() + cil_build_policydb(), we
 * re-enter the same verify region by calling the PUBLIC cil_post_process()
 * a SECOND time on the already-built db. cil_build_policydb() walks and may
 * reorganize AST/binary state (cil_binary_create_allocated_pdb ->
 * cil_tree_walk), so a re-entrant verify pass over post-build state drives
 * __cil_verify_classperms with a different object lifetime than the compile
 * pass -- a path no accepted harness walks. cil_post_process is a public
 * entry point into the exact crash region.
 *
 * The bytes->API mapping (cil_add_file(db,"fuzz",data,size)) is kept
 * identical to the reference harness so the recorded PoC remains a valid
 * seed.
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
	sepol_policydb_t *pdb = NULL;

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

	/* Same bytes->API mapping as the reference harness: the PoC stays a
	 * valid seed. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* First pass: parse/build/resolve/post-process. On the vulnerable
	 * build the recorded PoC trips the known UAF here already; on a build
	 * where that is fixed, execution continues into the new route below. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* Build the binary policy. Internally walks the AST
	 * (cil_binary_create_allocated_pdb -> cil_tree_walk) and may mutate
	 * class/perm/classperms structures referenced by the verify pass. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: re-enter the verify region through the public
	 * cil_post_process() a second time, now over post-build AST state.
	 * This re-runs cil_pre_verify -> cil_tree_walk ->
	 * __cil_pre_verify_helper -> __cil_verify_map_class -> cil_symtab_map
	 * -> hashtab_map -> __verify_map_perm_classperms ->
	 * __cil_verify_classperms with a different object lifetime than the
	 * compile-time pass. A classperms set that was freed/rebuilt during
	 * binary generation and is still referenced here is the sibling of the
	 * original use-after-free. No accepted harness drives this re-entrant
	 * verify pass. */
	(void)cil_post_process(db);

	/* And once more, to exercise idempotence of verify over the same
	 * post-processed state -- repeated verification must not fault. */
	(void)cil_post_process(db);

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	return 0;
}