#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* cil_build_ast / cil_resolve_ast are not in the public cil.h but are real
   symbols in the library; declare them to drive the AST manually and avoid
   cil_compile's pre_verify (which re-finds the known crash). */
struct cil_tree;
struct cil_tree_node;
extern int cil_build_ast(struct cil_db *db, struct cil_tree_node *parse_tree, struct cil_tree_node *ast);
extern int cil_resolve_ast(struct cil_db *db, struct cil_tree_node *current);
extern void cil_tree_destroy(struct cil_tree **tree);

/* The cil_db layout exposes parse/ast trees with a root node. We only need
   the root pointers; access them through an opaque forward struct matching
   the real layout order (parse, ast as the first two struct cil_tree*). */
struct cil_db_peek {
	struct cil_tree *parse;
	struct cil_tree *ast;
};
struct cil_tree_peek {
	struct cil_tree_node *root;
};

/* cil_write_policy_conf: void return, (FILE *out, struct cil_db *db). */
extern void cil_write_policy_conf(FILE *out, struct cil_db *db);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	FILE *dev_null = NULL;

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

	/* Same byte->API mapping as the reference harness: raw (data,size). */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* New route: do NOT call cil_compile (which runs pre_verify and
	   re-finds the known crash before anything else). Instead run the
	   build + resolve passes manually, then drive the resolved AST
	   through cil_write_policy_conf, reaching the region via
	   cil_te_rules_to_policy -> cil_tree_walk rather than
	   cil_pre_verify -> __cil_verify_map_class. The same dangling
	   classperms (classmapping/classpermissionset in a disabled
	   optional) are walked here on the policy.conf output path (H6). */
	{
		struct cil_db_peek *dbp = (struct cil_db_peek *)db;
		struct cil_tree_node *parse_root = NULL;
		struct cil_tree_node *ast_root = NULL;

		if (dbp->parse != NULL)
			parse_root = ((struct cil_tree_peek *)dbp->parse)->root;
		if (dbp->ast != NULL)
			ast_root = ((struct cil_tree_peek *)dbp->ast)->root;

		if (parse_root == NULL || ast_root == NULL)
			goto exit;

		if (cil_build_ast(db, parse_root, ast_root) != SEPOL_OK)
			goto exit;

		/* parse tree destroyed by cil_compile normally; we keep it
		   alive (library still owns it) and just resolve. */
		if (cil_resolve_ast(db, ast_root) != SEPOL_OK)
			goto exit;

		/* Emit policy.conf form of the resolved AST. This walks
		   avrules / classmappings and reads classperms, exercising
		   the stale-list region through a different innermost frame. */
		dev_null = fopen("/dev/null", "w");
		if (dev_null == NULL)
			dev_null = stderr;

		cil_write_policy_conf(dev_null, db);
	}

exit:
	if (dev_null != NULL && dev_null != stderr)
		fclose(dev_null);
	cil_db_destroy(&db);
	return 0;
}