#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4 route: cil_resolve_classperms via the policy-conf emission path.
 *
 * The accepted harnesses drive the resolved AST into cil_build_policydb /
 * sepol_policydb_write.  This harness instead drives the SAME compiled AST
 * through cil_write_policy_conf(), whose implementation walks the AST via
 * cil_block_te_rules_to_policy -> cil_tree_walk -> cil_tree_walk_core,
 * a region path no accepted harness exercises.  If the reset/re-resolve of
 * classmappings across a disabled optional leaves classperms items dangling,
 * the te-rules emission walk dereferences them while printing map classes /
 * classmappings, a sibling site for the same root-cause dangling pointer.
 *
 * Byte-to-API mapping is kept IDENTICAL to the reference harness: the whole
 * (data,size) buffer is handed to cil_add_file as the policy source, so the
 * recorded PoC stays a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	FILE *conf_fp = NULL;

	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same byte-to-API mapping as the reference harness. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* Compiles: build AST, resolve (incl. optional disable + reset +
	 * re-resolve of classmappings/classperms), qualify, post-process. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: emit the human-readable policy.conf.  This walks the
	 * already-resolved AST through cil_block_te_rules_to_policy and the
	 * cil_tree_walk machinery, touching map classes and classmappings and
	 * their (possibly stale) classperms lists along a path the other
	 * harnesses never take. */
	conf_fp = fopen("/dev/null", "w");
	if (conf_fp == NULL)
		goto exit;

	(void)cil_write_policy_conf(conf_fp, db);

exit:
	if (conf_fp != NULL)
		fclose(conf_fp);
	cil_db_destroy(&db);
	return 0;
}