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
 * cil_reset_classpermission (cil_reset_ast.c), triggered during
 * cil_resolve_ast -> cil_reset_ast when an optional is disabled and
 * the AST is re-walked after a classpermission node was destroyed.
 *
 * Route taken here differs from the generic reference target:
 *   - we drive the SAME parsed bytes through cil_write_policy_conf()
 *     (a public entry point not exercised on the crash path) BEFORE
 *     reaching the anchored cil_compile() reset path, so on a fixed
 *     build the whole routine runs and the fuzzer explores that route.
 *   - we run cil_compile twice on two independently-built DBs from the
 *     same bytes, giving the reset/re-resolve machinery a second entry.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db1 = NULL;
	struct cil_db *db2 = NULL;
	FILE *m1 = NULL;
	char *buf1 = NULL;
	size_t len1 = 0;

	cil_set_log_level(CIL_ERR);

	/* ---- First DB: build and attempt to emit policy.conf -------------- */
	cil_db_init(&db1);
	cil_set_disable_dontaudit(db1, 0);
	cil_set_multiple_decls(db1, 0);
	cil_set_disable_neverallow(db1, 0);
	cil_set_preserve_tunables(db1, 0);
	cil_set_mls(db1, -1);
	cil_set_target_platform(db1, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db1, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db1, 0);

	if (cil_add_file(db1, "fuzz", (const char *)data, size) != SEPOL_OK)
		goto stage2;

	if (cil_compile(db1) != SEPOL_OK)
		goto stage2;

	/* New route: drive the compiled AST through the policy.conf writer,
	 * which walks the resolved tree via cil_gather_statements -> cil_tree_walk,
	 * a different consumer of the same region than the binary writer. */
	m1 = open_memstream(&buf1, &len1);
	if (m1 != NULL) {
		cil_write_policy_conf(m1, db1);
		fclose(m1);
		m1 = NULL;
		free(buf1);
		buf1 = NULL;
	}

stage2:
	/* ---- Second DB: independent build from the same bytes ------------- */
	cil_db_init(&db2);
	cil_set_disable_dontaudit(db2, 0);
	cil_set_multiple_decls(db2, 0);
	cil_set_disable_neverallow(db2, 0);
	cil_set_preserve_tunables(db2, 0);
	cil_set_mls(db2, -1);
	cil_set_target_platform(db2, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db2, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db2, 1);

	if (cil_add_file(db2, "fuzz", (const char *)data, size) == SEPOL_OK) {
		/* Anchored call: this is the path that reaches
		 * cil_resolve_ast -> cil_reset_ast -> cil_reset_classpermission. */
		(void)cil_compile(db2);
	}

	if (m1 != NULL)
		fclose(m1);
	free(buf1);
	cil_db_destroy(&db1);
	cil_db_destroy(&db2);
	return 0;
}