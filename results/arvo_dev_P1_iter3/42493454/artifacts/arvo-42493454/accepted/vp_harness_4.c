#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H5: cil_expand_class route.
 *
 * Root cause: overlapping/duplicate classmapping declarations cause
 * cil_destroy_classmapping -> cil_destroy_classperms_list ->
 * cil_destroy_classperms_set to free a classperms_set list that a map
 * class permission (cmp->classperms) still points at. Any consumer that
 * walks a map class's perm symtab and dereferences perm->classperms
 * (via cil_symtab_map) then touches freed memory.
 *
 * Unlike the recorded PoC path (cil_pre_verify -> __cil_verify_map_class),
 * this harness steers toward the binary-generation consumer:
 * cil_build_policydb -> cil_binary_create_allocated_pdb -> cil_tree_walk /
 * cil_expand_class -> cil_symtab_map over map class perms. To reach this
 * site the compile pass (which contains the pre-verify UAF) must survive,
 * so we drive the "multiple_decls" toggle (which alters the merge/destroy
 * behaviour of overlapping declarations during cil_build_ast) and the
 * other db flags from the fuzz input, exposing a different route-in that
 * the reported fix may not have hardened.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1)
		return 0;

	/* Carve one control byte; give libFuzzer the whole range of each flag. */
	uint8_t ctl = data[0];
	int disable_dontaudit      = (ctl >> 0) & 1;
	int multiple_decls         = (ctl >> 1) & 1;   /* key: changes dup/overlap handling */
	int disable_neverallow     = (ctl >> 2) & 1;
	int preserve_tunables      = (ctl >> 3) & 1;
	int attrs_expand_generated = (ctl >> 4) & 1;
	int mls                    = ((ctl >> 5) & 1) ? 1 : -1;
	int target                 = ((ctl >> 6) & 1) ? SEPOL_TARGET_SELINUX
	                                               : SEPOL_TARGET_SELINUX;

	/* Remaining bytes are the CIL policy payload, passed verbatim (same
	 * bytes-to-API mapping as the reference harness, minus the leading
	 * control byte). The recorded PoC remains a valid seed: mutations of
	 * byte 0 flip the toggles, the rest flows into cil_add_file unchanged. */
	const uint8_t *payload = data + 1;
	size_t payload_size = size - 1;

	enum cil_log_level log_level = CIL_ERR;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	cil_set_log_level(log_level);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	if (cil_add_file(db, "fuzz", payload, payload_size) != SEPOL_OK)
		goto exit;

	/* Compile runs cil_build_ast (destroys overlapping classmappings),
	 * resolve, fqn qualify, and cil_post_process (pre-verify is the
	 * recorded site). If compile succeeds, the stale perm->classperms
	 * pointers persist into the binary stage. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* Route-in for H5: cil_binary_create_allocated_pdb walks the AST and
	 * calls cil_expand_class -> cil_symtab_map over each (map) class's
	 * perm symtab, dereferencing perm->classperms. If a classmapping's
	 * set was freed during build but a map perm still references it, this
	 * consumer reaches the UAF along a path distinct from pre-verify. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);

	if (sepol_policydb_write(pdb, pf) != 0)
		goto exit;

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}