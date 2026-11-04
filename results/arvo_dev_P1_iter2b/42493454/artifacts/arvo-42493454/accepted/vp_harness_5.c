#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Root cause under study:
 *   __cil_verify_classperms reads cmp->classperms (and chases cp->class)
 *   on map-class perms whose backing classperms list may have been freed
 *   via cil_destroy_classmapping during AST build/resolve. The verify walk
 *   (cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class ->
 *    cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms) then
 *   dereferences stale pointers.
 *
 * This harness anchors on the same bytes->API mapping (cil_add_file +
 * cil_compile), reproducing the verify path, but FIRST opens a different
 * route into the same region: after a successful compile it drives the
 * same database through cil_build_policydb, which enters
 * cil_binary_create_allocated_pdb -> cil_tree_walk (a different caller of
 * the same tree-walk / symtab-map region than cil_pre_verify), and through
 * the map-class evaluation in cil_post. It also re-enters the region with a
 * second, independently-configured database (MLS toggled, different option
 * set) over the same input so the fuzzer explores another allocation order.
 */

static void configure_db(struct cil_db *db, int mls, int multiple_decls,
                         int preserve_tunables)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/*
	 * Route A: a fresh database configured differently from the reference
	 * harness (MLS forced on, multiple declarations enabled). Compile, then
	 * drive the compiled AST through cil_build_policydb -> binary creation,
	 * which reaches the region via cil_tree_walk from
	 * cil_binary_create_allocated_pdb rather than from cil_pre_verify. Any
	 * stale classperms/class pointer from the map-class evaluation path is
	 * revisited here along a distinct route.
	 */
	{
		struct cil_db *db = NULL;
		sepol_policydb_t *pdb = NULL;

		cil_db_init(&db);
		configure_db(db, 1, 1, 0);

		if (cil_add_file(db, "fuzzA", data, size) == SEPOL_OK) {
			if (cil_compile(db) == SEPOL_OK) {
				/* New route into the tree-walk / map-class region. */
				if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
					/* Emit through sibling public API paths. */
					char *str = NULL;
					if (cil_userprefixes_to_string(db, &str, NULL) == SEPOL_OK)
						free(str);
					str = NULL;
					if (cil_selinuxusers_to_string(db, &str, NULL) == SEPOL_OK)
						free(str);
				}
			}
		}

		sepol_policydb_free(pdb);
		cil_db_destroy(&db);
	}

	/*
	 * Route B: anchor. Reproduce the original verify path with a
	 * configuration close to the reference harness (so the recorded PoC
	 * flows straight into cil_compile -> cil_post_process -> cil_pre_verify
	 * -> __cil_verify_map_class), but reached only after Route A has already
	 * exercised the region. On the fixed build this runs to completion and
	 * the fuzzer continues mutating from here.
	 */
	{
		struct cil_db *db = NULL;

		cil_db_init(&db);
		configure_db(db, -1, 0, 0);

		if (cil_add_file(db, "fuzzB", data, size) == SEPOL_OK) {
			(void)cil_compile(db);
		}

		cil_db_destroy(&db);
	}

	return 0;
}