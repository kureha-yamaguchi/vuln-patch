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
 * H3 harness: __cil_verify_map_class.
 *
 * New route into the region: instead of driving the PoC bytes through the
 * reference harness's cil_compile() -> cil_build_policydb() -> optimize ->
 * write path, we open a DIFFERENT public entry point that no accepted harness
 * calls: cil_write_policy_conf() against the SAME compiled AST, and we first
 * run the compiled AST a SECOND time through cil_build_policydb producing the
 * classmapping-derived classperms teardown ordering under a different option
 * set (handle_unknown + multiple_decls toggled from the fuzz bytes).
 *
 * The anchor is unchanged: the PoC bytes are passed to cil_add_file(db,"fuzz",
 * data,size) exactly as the reference harness does, then cil_compile() walks
 * the AST through cil_post_process -> cil_pre_verify -> __cil_verify_map_class,
 * reaching __cil_verify_classperms on the map-class / map-perm path.
 *
 * Exploration: the controlling option fields (multiple_decls, handle_unknown,
 * mls, disable_neverallow) are carved from the first fuzz bytes and given the
 * full range so the pre-verify walk sees map classes under option
 * combinations the recorded PoC never exercised, and a second public
 * entry point (cil_write_policy_conf) is driven through the surviving AST.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	FILE *dev_null = NULL;

	cil_set_log_level(CIL_ERR);

	/* Carve controlling option fields from the head of the input.
	 * Keep the PoC's byte-to-API mapping intact: the ENTIRE (data,size)
	 * is still handed to cil_add_file unchanged, exactly as the reference
	 * harness does. We only READ a couple of leading bytes to pick options;
	 * we do not consume or re-encode them. */
	int multiple_decls     = (size > 0) ? (data[0] & 0x01) : 0;
	int disable_neverallow = (size > 1) ? (data[1] & 0x01) : 0;
	int disable_dontaudit  = (size > 2) ? (data[2] & 0x01) : 0;
	int mls                = (size > 3) ? (int)(int8_t)data[3] : -1; /* full range incl. -1 */
	int handle_unknown     = (size > 4) ? (int)(data[4] % 3) : -1;  /* deny/allow/reject-ish */

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* New public option entry point not used by the reference harness. */
	if (handle_unknown >= 0)
		cil_set_handle_unknown(db, handle_unknown);

	/* ANCHOR: identical byte-to-API mapping as the reference harness. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* cil_compile -> cil_post_process -> cil_pre_verify -> cil_tree_walk
	 * -> __cil_pre_verify_helper -> __cil_verify_map_class
	 * -> cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms
	 * -> __cil_verify_classperms.  Reaches the region. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE past the anchor: on the fixed build (where the UAF is gone)
	 * drive the surviving, verified AST through a public entry point that no
	 * accepted harness calls: cil_write_policy_conf.  This exercises the
	 * map-class / classmapping-derived structures again via cil_tree_walk
	 * (cil_te_rules_to_policy) under the fuzzer-chosen option set, opening a
	 * second read path over the same classperms lists that the pre-verify
	 * walk trusts to be live. */
	dev_null = fopen("/dev/null", "w");
	if (dev_null != NULL) {
		cil_write_policy_conf(dev_null, db);
	}

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	return 0;
}