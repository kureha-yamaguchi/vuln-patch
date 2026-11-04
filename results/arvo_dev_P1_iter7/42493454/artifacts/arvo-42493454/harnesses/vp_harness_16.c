#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H8 route: drive the recorded PoC bytes through cil_compile() exactly as the
 * reference harness does (same byte-to-API mapping, no prefix, no re-encode),
 * so the classperms build/verify region is exercised. But instead of stopping
 * at the first compile like the reference harness, open a NEW ROUTE: on a
 * SUCCESSFUL compile, re-drive the SAME source text through a SECOND, fully
 * independent cil_db built with a DIFFERENT option set, this time exporting
 * through the public text-export entry point cil_write_policy_conf() -- a
 * public function no accepted harness in this set calls -- which walks the AST
 * again (cil_te_rules_to_policy -> cil_tree_walk -> ...) over the classperms
 * region. This gives the fuzzer a second, distinct AST-walk route into the
 * same lifetime-sensitive classperms structures.
 *
 * All calls are real public API. Nothing the library owns is freed twice.
 */

static int build_db_from_bytes(struct cil_db **out_db,
                               const uint8_t *data, size_t size,
                               int multiple_decls)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same byte-to-API mapping as the reference harness: raw (data,size). */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1;
	}

	if (cil_compile(db) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1;
	}

	*out_db = db;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	struct cil_db *db2 = NULL;
	char *conf = NULL;

	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/*
	 * ANCHOR: compile the PoC bytes exactly as the reference harness does.
	 * On the vulnerable build the recorded PoC trips the classperms UAF
	 * inside cil_compile()'s pre-verify pass here.
	 */
	if (build_db_from_bytes(&db, data, size, /*multiple_decls=*/0) != 0)
		return 0;

	/*
	 * EXPLORE: the first compile succeeded (fixed build / mutated input).
	 * Open a NEW ROUTE into the classperms region that no accepted harness
	 * walks: a fresh, independent compile with multiple_decls enabled,
	 * then export via the public cil_write_policy_conf() text writer. That
	 * export re-walks the AST (cil_tree_walk -> cil_te_rules_to_policy and
	 * class/perm emission) over the same classperms structures, giving a
	 * distinct AST-walk route into the lifetime-sensitive region.
	 */
	if (build_db_from_bytes(&db2, data, size, /*multiple_decls=*/1) == 0) {
		/*
		 * cil_write_policy_conf(FILE *out, struct cil_db *db).
		 * Use a real sink so the whole writer runs.
		 */
		FILE *sink = fopen("/dev/null", "w");
		if (sink != NULL) {
			(void)cil_write_policy_conf(sink, db2);
			fclose(sink);
		}
		cil_db_destroy(&db2);
	}

	(void)conf;
	cil_db_destroy(&db);
	return 0;
}