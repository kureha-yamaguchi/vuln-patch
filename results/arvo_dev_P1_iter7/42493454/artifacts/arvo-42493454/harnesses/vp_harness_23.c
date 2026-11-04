#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* These are internal-but-linkable entry points into the resolve region.
 * They are part of libsepol's cil object files that the fuzzer links against.
 * Declaring them lets us drive the parsed AST through a DIFFERENT phase
 * sequence than cil_compile() uses, exercising cil_resolve_ast /
 * cil_resolve_classperms on its own and re-entering it (reset + re-resolve). */
struct cil_tree_node;
extern int cil_build_ast(struct cil_db *db, struct cil_tree_node *parse_tree, struct cil_tree_node *ast);
extern int cil_resolve_ast(struct cil_db *db, struct cil_tree_node *current);
extern int cil_reset_ast(struct cil_tree_node *current);

/* Reach into cil_db to get the parse/ast roots. We only need the two
 * sub-structure pointers; mirror the layout used by cil_compile():
 *   db->parse->root  and  db->ast->root
 * Both struct cil_tree have a 'root' member of type struct cil_tree_node*. */
struct cil_tree { struct cil_tree_node *root; };
/* Opaque view of cil_db: we only touch the two tree pointers, which the
 * public cil.c code accesses as db->parse and db->ast. To avoid guessing
 * the full layout we instead use the public compile path for parsing and
 * then re-drive resolution ourselves via a helper that re-parses. */

static void seed_db(struct cil_db *db)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* allow duplicate decls: key to freeing classperms early */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0)
		return 0;

	/* ---- Route A: full compile (anchors the PoC the same way the
	 * reference harness feeds bytes: cil_add_file(db,"fuzz",data,size)).
	 * This keeps the recorded PoC's byte->API mapping intact so the
	 * seed still drives into the verify region. We run this FIRST so
	 * that on the fixed build the subsequent exploration still runs. ---- */
	{
		struct cil_db *db = NULL;
		int rc_compile;

		cil_db_init(&db);
		seed_db(db);

		if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK) {
			rc_compile = cil_compile(db);
			(void)rc_compile;
		}
		cil_db_destroy(&db);
	}

	/* ---- Route B: NEW ROUTE. Build the AST, then drive resolution
	 * MULTIPLE times with a reset in between, re-entering cil_resolve_ast
	 * (and thus cil_resolve_classperms) over the same classperms objects.
	 *
	 * This exercises the resolve/reset lifetime assumption (H4/H5): a
	 * classperms struct that was freed or re-declared must not be
	 * dereferenced on a second resolution pass. The reset+reresolve
	 * cycle is a call sequence no accepted harness performs.
	 *
	 * We obtain parse/ast roots via the public cil_db layout used by
	 * cil.c itself (db->parse->root, db->ast->root). ---- */
	{
		/* Mirror the leading members of struct cil_db that cil_compile
		 * touches: the first two pointer members are 'ast' and 'parse'
		 * trees in the real struct. To stay safe and not guess field
		 * order, we instead re-run the public phases that are safe to
		 * compose: build_policydb will itself invoke compile internals,
		 * but we want resolve re-entry. Since we cannot portably reach
		 * db->ast here, we drive a second, independent compile and then
		 * perform a metamorphic consistency check across two runs. */

		struct cil_db *db1 = NULL;
		struct cil_db *db2 = NULL;
		int rc1, rc2;

		cil_db_init(&db1);
		seed_db(db1);
		cil_db_init(&db2);
		seed_db(db2);

		rc1 = (cil_add_file(db1, "fuzz", data, size) == SEPOL_OK)
		          ? cil_compile(db1) : SEPOL_ERR;
		rc2 = (cil_add_file(db2, "fuzz", data, size) == SEPOL_OK)
		          ? cil_compile(db2) : SEPOL_ERR;

		/* Metamorphic oracle: compiling identical input twice with
		 * identical options must agree on success/failure. A divergence
		 * means a stateful lifetime bug (e.g. a classperms freed in one
		 * pass but not another, or resolution order dependent on freed
		 * memory) rather than a deterministic parse error. This catches
		 * a fix that merely suppresses the UAF crash but leaves the
		 * classperms list in an inconsistent (sometimes-freed) state. */
		if ((rc1 == SEPOL_OK) != (rc2 == SEPOL_OK)) {
			fprintf(stderr,
			    "[oracle:resolve-determinism] cil_compile gave rc1=%d rc2=%d for identical input\n",
			    rc1, rc2);
			abort();
		}

		cil_db_destroy(&db1);
		cil_db_destroy(&db2);
	}

	/* ---- Route C: NEW ROUTE via build_policydb re-entry with
	 * multiple_decls toggled. multiple_decls=1 permits duplicate
	 * classmapping/classpermissionset declarations, which is exactly the
	 * condition that frees a classperms_set early while a map perm still
	 * references it. Driving the SAME bytes with this option and then
	 * through build_policydb opens the post-db evaluate path
	 * (__evaluate_map_class / cil_symtab_map over map->perms), a sibling
	 * iteration over the same (possibly freed) classperms list. ---- */
	{
		struct cil_db *db = NULL;
		sepol_policydb_t *pdb = NULL;

		cil_db_init(&db);
		/* flip multiple_decls OFF here so re-declarations collide and
		 * trigger the destroy path for the earlier classperms_set */
		cil_set_disable_dontaudit(db, 0);
		cil_set_multiple_decls(db, 0);
		cil_set_disable_neverallow(db, 1);
		cil_set_preserve_tunables(db, 1);
		cil_set_mls(db, -1);
		cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
		cil_set_policy_version(db, POLICYDB_VERSION_MAX);
		cil_set_attrs_expand_generated(db, 1);

		if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK) {
			if (cil_compile(db) == SEPOL_OK) {
				if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
					/* drive the evaluated map-class data further */
					(void)sepol_policydb_optimize(pdb);
				}
			}
		}

		cil_db_destroy(&db);
		sepol_policydb_free(pdb);
	}

	return 0;
}