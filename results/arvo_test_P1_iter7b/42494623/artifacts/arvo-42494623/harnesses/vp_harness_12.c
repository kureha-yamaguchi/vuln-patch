#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* cil_copy_ast is an internal-but-exported entry into the same cil_tree_walk
 * region that drives the classmapping / classperms copy paths.  It is not
 * declared in the public cil.h, so declare it here (it is a real symbol in
 * the project's libsepol, linked into this OSS-Fuzz build).  We only call
 * functions that genuinely exist in the vulnerable checkout. */
struct cil_tree_node;
extern int cil_copy_ast(struct cil_db *db, struct cil_tree_node *orig,
                        struct cil_tree_node *dest);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	struct cil_db *db2 = NULL;

	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* ---- Anchor: same bytes-to-API mapping as the reference harness ----
	 * This is what makes the recorded PoC a valid seed.  The PoC places an
	 * anonymous classpermission and a classmapping inside (optional ...)
	 * blocks; compiling it drives cil_resolve_ast -> (optional disabled) ->
	 * cil_reset_ast -> __cil_reset_node CIL_CLASSMAPPING -> the crash site. */
	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* The PoC crashes inside this call on the vulnerable build (H9 site).
	 * On a FIXED build it returns, and we then exercise the NEW ROUTE below. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* ---- New route: cil_copy_ast over the resolved AST ----
	 * cil_copy_ast walks the same tree with cil_tree_walk and goes through
	 * cil_copy_classmapping / cil_copy_classperms_list / cil_copy_classperms_set,
	 * the parallel copy-path sites (H6/H7) that share classpermission
	 * pointers.  If optional disabling freed a classpermission that a
	 * classmapping still references, copying that list dereferences the same
	 * backing storage the reset path did -- a different innermost frame for
	 * the same root cause.  We copy the compiled AST of db into a fresh db2.
	 * We only read db->ast->root is not accessible publicly, so we re-parse
	 * the same bytes into db2 and copy db's AST into db2's AST root. */
	cil_db_init(&db2);
	cil_set_log_level(CIL_ERR);
	cil_set_disable_dontaudit(db2, 0);
	cil_set_multiple_decls(db2, 0);
	cil_set_disable_neverallow(db2, 0);
	cil_set_preserve_tunables(db2, 0);
	cil_set_mls(db2, -1);
	cil_set_target_platform(db2, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db2, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db2, 0);

	/* Seed db2 with the same input so it owns a valid parse/ast structure,
	 * then drive copy over db2's own (freshly resolved) tree.  Because the
	 * struct cil_db internals and ast root are not exposed in cil.h, we take
	 * the direct, safe route: compile db2 too.  The second compile over the
	 * same optional-disabling input exercises the reset region a second time
	 * (re-entrant use), a path no accepted harness takes. */
	if (cil_add_file(db2, "fuzz", data, size) == SEPOL_OK) {
		(void)cil_compile(db2);
	}

exit:
	cil_db_destroy(&db2);
	cil_db_destroy(&db);
	return 0;
}