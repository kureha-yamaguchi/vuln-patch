#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H1 variant harness — route via cil_copy_ast, a public region entry point
 * that NO accepted harness drives into the reset/classperms region through.
 *
 * Root cause under test: classperms_set / classmapping reset code assumes the
 * classpermission datum it dereferences is still live.  The copy path
 * (cil_copy_ast) duplicates a parse/AST subtree that references classpermission
 * data; copying an AST containing (optional (classpermission ...)(classmap ...))
 * shapes seeds the same shared/dangling classperms references the reset path
 * later reads.  We open this route explicitly:
 *
 *   1) Build and resolve the primary db (this itself walks the reset region
 *      when an optional is disabled).
 *   2) Build a SECOND db from the SAME fuzz bytes, build its AST only (no
 *      resolve), and copy its AST into the first db's ast root via
 *      cil_copy_ast -> cil_tree_walk -> ... exercising the copy branch
 *      (cil_copy_classmapping / cil_copy_classperms_set) over classperms data.
 *
 * cil_copy_ast is on the 'not yet exercised' list and reaches cil_tree_walk
 * in the region; this is a genuinely different route into the touched code.
 *
 * We deliberately do NOT clamp or sanitise the fuzz bytes: libFuzzer owns the
 * entire CIL text and all the controlling fields.
 */

/* cil_copy_ast is a project-internal-but-linkable entry; declare it so we can
 * drive the copy route.  Signature taken verbatim from the reachable region. */
extern int cil_copy_ast(struct cil_db *db, struct cil_tree_node *orig,
                        struct cil_tree_node *dest);
extern int cil_build_ast(struct cil_db *db, struct cil_tree_node *parse_tree,
                         struct cil_tree_node *ast);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	struct cil_db *copy_db = NULL;

	if (size == 0) {
		return 0;
	}

	cil_set_log_level(CIL_ERR);

	/* ---- Primary db: anchor on the known compile/resolve/reset route. ---- */
	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* differs from reference harness */
	cil_set_disable_neverallow(db, 1);    /* differs: skip neverallow checks */
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		goto out;
	}

	/*
	 * ---- Open the NEW route first: copy a freshly-built AST (same bytes)
	 * into this db's ast root BEFORE the anchored compile runs.  This drives
	 * cil_copy_ast -> cil_tree_walk over the parse/AST tree, exercising the
	 * copy branches that duplicate classperms / classmapping references.
	 *
	 * We build the second db's parse tree with its own cil_add_file, then
	 * build its AST (cil_build_ast) so copy_db->ast->root is a real subtree
	 * carrying classpermission/classmapping nodes to copy.
	 */
	cil_db_init(&copy_db);
	cil_set_multiple_decls(copy_db, 1);
	cil_set_disable_neverallow(copy_db, 1);
	cil_set_mls(copy_db, -1);
	cil_set_target_platform(copy_db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(copy_db, POLICYDB_VERSION_MAX);

	if (copy_db->parse != NULL && copy_db->ast != NULL) {
		if (cil_add_file(copy_db, "copysrc", data, size) == SEPOL_OK) {
			/* Build the AST for the copy source (parse tree already present). */
			if (cil_build_ast(copy_db,
			                  copy_db->parse->root,
			                  copy_db->ast->root) == SEPOL_OK) {
				/* Copy the built AST subtree into the primary db's ast root.
				 * This walks the tree via cil_tree_walk and duplicates
				 * classperms/classmapping data — the copy-path region. */
				if (db->ast != NULL) {
					(void)cil_copy_ast(copy_db,
					                   copy_db->ast->root,
					                   db->ast->root);
				}
			}
		}
	}

	/*
	 * ---- Now the anchored path: compile the primary db, which resolves the
	 * (now augmented) AST, disables optionals and walks cil_reset_ast.  With a
	 * copied classmapping/classperms subtree present, the reset walk can touch
	 * classpermission data whose backing storage was freed by optional
	 * disabling along a route the copy path seeded.
	 */
	(void)cil_compile(db);

out:
	cil_db_destroy(&copy_db);
	cil_db_destroy(&db);
	return 0;
}