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
 * Sibling-route harness for the classperms use-after-free rooted in the
 * cil_pre_verify / __cil_verify_map_class / __cil_verify_classperms chain.
 *
 * The accepted harness reaches the region by compiling ONCE and letting
 * cil_compile() invoke cil_post_process() internally. This harness takes a
 * DIFFERENT public route into the same region:
 *
 *   - It compiles the fuzzed policy into the AST and a policydb as usual, but
 *   - it then REBUILDS a policydb a second time from the same compiled db via
 *     cil_build_policydb(), exercising the re-entrant binary-emission path
 *     (cil_binary_create_allocated_pdb -> cil_tree_walk ... and the
 *     cil_expand_class / __evaluate_map_class symtab-map callbacks) a second
 *     time over AST state whose classperms lists were already consumed/freed
 *     during the first post-process pass.
 *
 * The root cause is that classperms-set data owned by a classmapping can be
 * destroyed (cil_destroy_classperms_set) while a map-class perm still points at
 * it; re-driving the binary-build walk over the same db a second time attacks
 * the same dangling-reference assumption from a path the pre_verify-only route
 * does not cover (hashtab_map/cil_symtab_map callbacks under cil_binary).
 *
 * To keep the recorded-PoC anchor intact, (data, size) is passed to
 * cil_add_file exactly as the reference harness does, and cil_compile() is the
 * first thing driven over it -- so the original crash still reproduces on the
 * vulnerable build, while on a fixed build the second build path becomes new
 * explorable ground.
 */

static struct cil_db *build_db(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}

	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb1 = NULL;
	sepol_policydb_t *pdb2 = NULL;

	cil_set_log_level(CIL_ERR);

	db = build_db(data, size);
	if (db == NULL)
		goto exit;

	/* Anchor: this compiles + post-processes the recorded PoC and
	 * reproduces the known crash on the vulnerable build. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* First binary emission: drives cil_binary_create_allocated_pdb and the
	 * class/map-class expansion callbacks over the compiled AST. */
	if (cil_build_policydb(db, &pdb1) != SEPOL_OK)
		goto exit;

	/* New route: re-drive the binary-build walk a SECOND time over the same
	 * already-processed db. This re-enters cil_tree_walk / cil_symtab_map
	 * driven class-expansion over AST state whose classperms lists may have
	 * been consumed during the first pass -- the same dangling-classperms
	 * assumption, reached from the binary path rather than pre_verify. */
	if (cil_build_policydb(db, &pdb2) != SEPOL_OK)
		goto exit;

	/* Metamorphic-ish oracle: two builds of the same immutable compiled db
	 * must both succeed or the second must be a clean failure, never a
	 * silent inconsistency where one pdb is produced and the other is not
	 * for identical input state. */
	if ((pdb1 != NULL) != (pdb2 != NULL)) {
		fprintf(stderr,
			"[oracle:double-build] cil_build_policydb produced "
			"inconsistent results for identical compiled db\n");
		abort();
	}

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb1);
	sepol_policydb_free(pdb2);
	return 0;
}