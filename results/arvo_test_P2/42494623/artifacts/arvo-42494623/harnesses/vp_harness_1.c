#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a fresh db from the fuzzed bytes and run the full compile pipeline.
 * cil_compile() internally walks: cil_resolve_ast() -> (optional disabled) ->
 * cil_reset_ast() -> cil_tree_walk -> __cil_reset_node ->
 * cil_reset_classmapping / cil_reset_classpermission ->
 * cil_reset_classperms_list -> cil_reset_classperms_set ->
 * cil_reset_classpermission  <-- the patched region.
 *
 * This is the most direct public route into the touched code: the
 * optional-block-disabling reset path. We keep the reference harness's
 * exact bytes->cil_add_file mapping so the recorded PoC stays valid, then
 * diverge by driving the same parsed state through repeated / re-entrant
 * compiles on independent databases. */

static struct cil_db *make_db(void)
{
	struct cil_db *db = NULL;
	cil_db_init(&db);
	if (db == NULL)
		return NULL;
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* ---- Route A: direct compile (anchor path, same mapping as the
	 * reference harness, so the recorded PoC drives it unchanged). ---- */
	struct cil_db *db_a = make_db();
	if (db_a != NULL) {
		if (cil_add_file(db_a, "fuzz", data, size) == SEPOL_OK) {
			/* cil_compile reaches cil_resolve_ast -> cil_reset_ast
			 * -> ... -> cil_reset_classpermission (patched region). */
			if (cil_compile(db_a) == SEPOL_OK) {
				sepol_policydb_t *pdb = NULL;
				if (cil_build_policydb(db_a, &pdb) == SEPOL_OK) {
					sepol_policydb_optimize(pdb);
				}
				sepol_policydb_free(pdb);
			}
		}
		cil_db_destroy(&db_a);
	}

	/* ---- Route B: re-entrant / repeated use of the reset machinery.
	 * Feed the SAME fuzzed bytes into an independent database and compile
	 * again. This re-exercises the resolve/reset walk with a freshly
	 * allocated AST, probing whether the classperms-set reset path is
	 * robust across repeated optional-disabling resets (the root cause is
	 * a dangling classpermission reference during reset). ---- */
	struct cil_db *db_b = make_db();
	if (db_b != NULL) {
		/* Prepend/append nothing; keep exact bytes so mutations of the
		 * seed stay meaningful, but this second DB may hit different
		 * internal ordering of declarations vs optionals. */
		if (cil_add_file(db_b, "fuzz", data, size) == SEPOL_OK) {
			if (cil_compile(db_b) == SEPOL_OK) {
				sepol_policydb_t *pdb = NULL;
				if (cil_build_policydb(db_b, &pdb) == SEPOL_OK) {
					sepol_policydb_free(pdb);
				}
			}
		}
		cil_db_destroy(&db_b);
	}

	return 0;
}