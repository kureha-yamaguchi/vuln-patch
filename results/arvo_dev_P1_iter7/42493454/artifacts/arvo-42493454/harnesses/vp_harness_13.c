#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	FILE *out = NULL;

	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);

	/*
	 * Distinct option set: enable multiple_decls so that duplicate /
	 * re-declared classmapping / classpermission statements are accepted
	 * instead of rejected.  This drives the AST build + resolve through the
	 * re-declaration / reset paths (cil_reset_class -> cil_symtab_map over
	 * the map-perm hashtab, cil_fill_classperms building then freeing a
	 * cil_classperms while a reference may persist) that the single-decl
	 * reference harness never exercises -- a genuinely different route into
	 * the classperms lifetime region.
	 */
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 1);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/*
	 * Keep the reference harness's byte-to-API mapping EXACTLY: the raw
	 * (data, size) buffer is handed to cil_add_file unchanged, so the
	 * recorded PoC remains a valid trigger seed through cil_compile ->
	 * cil_post_process -> cil_pre_verify -> __cil_verify_map_class ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms.
	 */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/*
	 * NEW ROUTE, not called by any accepted harness: cil_write_policy_conf
	 * walks the (now resolved + post-processed) AST again via
	 * cil_te_rules_to_policy -> cil_tree_walk, re-reading class / classperms
	 * structures.  This is a second, independent traversal over the same
	 * classperms data whose lifetime is the root cause here; if an
	 * anonymous / re-declared classperms_set was freed while a reference
	 * persisted, this export-side walk dereferences it along a path the
	 * pre-verify fix did not harden.
	 */
	out = fopen("/dev/null", "w");
	if (out == NULL)
		goto exit;

	cil_write_policy_conf(out, db);

exit:
	if (out != NULL)
		fclose(out);
	cil_db_destroy(&db);
	return 0;
}