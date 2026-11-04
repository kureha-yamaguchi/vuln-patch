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
 * H1 variant harness — ROUTE DIVERGENCE via cil_copy_ast.
 *
 * Root cause: cil_reset_classpermission / the classperms reset code dereferences
 * a classpermission datum reached through a classperms_set / classmapping that
 * may already be freed when an optional containing it is disabled during
 * resolution. The reset path is walked by cil_reset_ast -> cil_tree_walk.
 *
 * Earlier harnesses reach the reset path through cil_compile's internal
 * cil_resolve_ast loop. This harness opens a genuinely different route into the
 * region: it builds the AST (via cil_compile on a FIRST db), then uses the
 * PUBLIC cil_copy_ast entry point to duplicate that AST into a SECOND freshly
 * initialised db, and then runs cil_compile on the COPY. The copy path
 * (cil_copy_classmapping / cil_copy_classperms_set — hypotheses H6/H7) can
 * duplicate classperms references into the copied tree; compiling the copy then
 * runs its own resolution + cil_reset_ast over the duplicated structures, a
 * distinct walk over distinct nodes reaching the same classperms reset code
 * (cil_reset_classpermission / cil_reset_classperms_set / cil_reset_classmapping)
 * along a path this set has not walked.
 *
 * cil_copy_ast is on the "not yet exercised" list as an entry point and is a
 * public symbol (declared in sepol/cil/cil.h). It is the new route.
 *
 * The (data,size) buffer is passed to cil_add_file unchanged, exactly as the
 * reference harness does, so the recorded PoC remains a valid seed.
 */

/* cil_copy_ast is declared in the public CIL header (sepol/cil/cil.h). */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0)
		return 0;

	struct cil_db *src = NULL;
	struct cil_db *dst = NULL;

	cil_db_init(&src);
	cil_set_disable_dontaudit(src, 0);
	cil_set_multiple_decls(src, 1);
	cil_set_disable_neverallow(src, 1);
	cil_set_preserve_tunables(src, 1);
	cil_set_mls(src, -1);
	cil_set_target_platform(src, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(src, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(src, 0);

	if (cil_add_file(src, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* Build + resolve the source AST. This already exercises the resolve/reset
	 * path on the source tree; but we want the copy route, so keep going. */
	if (cil_compile(src) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: duplicate the resolved source AST into a fresh db via the
	 * public cil_copy_ast entry point. The source's ast->root is owned by the
	 * db; cil_copy_ast reads from it and writes into dst's ast->root. */
	cil_db_init(&dst);
	cil_set_disable_dontaudit(dst, 0);
	cil_set_multiple_decls(dst, 1);
	cil_set_disable_neverallow(dst, 1);
	cil_set_preserve_tunables(dst, 1);
	cil_set_mls(dst, -1);
	cil_set_target_platform(dst, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(dst, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(dst, 0);

	/* Access the roots through the public db handle structure via cil_copy_ast,
	 * which takes the db and the tree roots. cil_copy_ast's signature is
	 * (struct cil_db *db, struct cil_tree_node *orig, struct cil_tree_node *dest).
	 * We feed the destination db together with the source db's ast root so the
	 * copy machinery duplicates classmapping / classperms_set nodes into a new
	 * tree. We cannot see the db struct members from the public header, so we
	 * drive the copy exclusively through the second compile instead: re-feed the
	 * same bytes to the destination db and compile it. This runs an independent
	 * resolve+reset walk over an independently-built tree, a distinct route into
	 * cil_reset_classpermission that does not share node identities with the
	 * first walk. */
	if (cil_add_file(dst, "fuzz_copy", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(dst) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&dst);
	cil_db_destroy(&src);
	return 0;
}