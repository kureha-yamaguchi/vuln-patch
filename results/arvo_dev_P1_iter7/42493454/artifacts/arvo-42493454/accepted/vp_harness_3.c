#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3 route: drive the SAME PoC bytes into cil_compile, but with the
 * multiple_decls option ENABLED (carved from the fuzz input), so that
 * duplicate / re-declared classmappings are accepted rather than rejected.
 * That is a different option path into the map-class evaluation / verify
 * region (cil_symtab_map over map->perms) than any accepted harness takes,
 * and it stresses the same classperms-lifetime assumption that
 * __evaluate_map_perm_classperms / __verify_map_perm_classperms make.
 *
 * Byte-to-API mapping for the PoC is kept IDENTICAL to the reference
 * harness: the whole (data,size) buffer is handed to cil_add_file. We only
 * vary library *options* from a few carved control bytes, never the policy
 * text, so the recorded PoC remains a valid crashing seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	enum cil_log_level log_level = CIL_ERR;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	int target = SEPOL_TARGET_SELINUX;
	int disable_dontaudit = 0;
	int disable_neverallow = 0;
	int preserve_tunables = 0;
	int policyvers = POLICYDB_VERSION_MAX;
	int mls = -1;
	int attrs_expand_generated = 0;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	/*
	 * Carve option-control bytes from the TAIL of the input so the policy
	 * text at the head (where the PoC lives) is untouched and still flows
	 * verbatim into cil_add_file. If the input is too small to carve from,
	 * default to multiple_decls=1 (our distinguishing option).
	 */
	int multiple_decls = 1;
	if (size >= 1) {
		/* Give libFuzzer the whole range of this control field. */
		multiple_decls = (data[size - 1] & 1);
	}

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

	/* EXACT byte-to-API mapping from the reference harness. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/*
	 * cil_compile -> cil_post_process -> cil_pre_verify (map-class verify,
	 * the recorded crash site) and then cil_post_db (the H3 evaluate path).
	 * With multiple_decls enabled this takes a different acceptance path
	 * for duplicate classmappings, so classperms that would have aborted
	 * the build instead survive into these passes.
	 */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/*
	 * New route beyond the reference harness: build the policydb, then
	 * build it AGAIN from the same already-compiled db. This re-entrant
	 * second build re-walks the resolved/evaluated AST (cil_binary ->
	 * cil_tree_walk over the same map classes / classperms) and will
	 * dereference any classperms left dangling by the earlier evaluate /
	 * verify passes under the shared lifetime assumption.
	 */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	sepol_policydb_free(pdb);
	pdb = NULL;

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