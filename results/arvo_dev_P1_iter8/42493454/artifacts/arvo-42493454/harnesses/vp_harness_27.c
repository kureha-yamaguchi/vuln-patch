#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* The CIL text policy writer. Not used by the reference harness, which uses
 * sepol_policydb_write (binary). This drives the cil_block_te_rules_to_policy /
 * cil_class_decls_to_policy region instead. Declared here with the signature
 * from the installed header form used by this project. */
extern void cil_write_policy_conf(FILE *out, struct cil_db *db);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	FILE *out = NULL;

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);          /* allow redeclarations -> different AST shapes */
	cil_set_disable_neverallow(db, 1);
	cil_set_preserve_tunables(db, 1);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Feed the fuzz bytes to the parser exactly as the reference harness does:
	 * same (data, size), no length prefix, no re-encoding. This keeps the
	 * recorded PoC a valid seed and drives it through cil_compile ->
	 * cil_post_process -> cil_pre_verify -> __cil_verify_map_class, the anchor. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: text policy.conf writer. This walks the compiled AST through
	 * cil_block_te_rules_to_policy / cil_class_decls_to_policy / cil_expand_class
	 * (via cil_tree_walk), a region the binary-writer harnesses never reach.
	 * On the fixed build (where the known UAF is gone) the whole writer runs
	 * and the fuzzer explores this path from mutated PoCs. */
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