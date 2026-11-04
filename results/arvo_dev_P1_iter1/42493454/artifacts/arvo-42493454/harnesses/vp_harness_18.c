/*
# Variant-analysis harness for the CIL classmapping use-after-free root cause.
#
# Root cause: classmapping / classpermission / classpermissionset structures are
# destroyed (cil_destroy_classmapping -> cil_destroy_classperms_list) while other
# AST nodes still hold raw pointers (cmp->classperms) into them. The verify pass
# (__cil_verify_classperms via the map-class walk) then reads freed memory.
#
# The already-found crash is reached through the vanilla cil_compile() flow with a
# single parse+compile of the PoC. This harness instead:
#   (a) EXPLORES before anchoring: parses the SAME input shape into TWO independent
#       cil_db objects and compiles them in interleaved/re-entrant order, exercising
#       the post/verify/symtab-map call graph more than once and from a second object;
#   (b) adds a METAMORPHIC / IDEMPOTENCE oracle: cil_compile() must be deterministic
#       in its accept/reject verdict for byte-identical input fed to two fresh db's.
#       A correct compiler cannot accept one and reject the identical other. If the
#       UAF corrupts allocator state such that the verdict diverges (without ASan
#       necessarily firing), the oracle reports it where no sanitizer would.
#
# The main-input byte mapping is kept identical to the reference harness
# (cil_add_file(db, "fuzz", data, size)), so the recorded PoC remains a valid seed.
*/

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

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

	/* Keep the reference harness byte mapping: pass (data, size) verbatim. */

	/* --- EXPLORE: a first db parsed/compiled through the full flow. --- */
	struct cil_db *db1 = make_db();
	int add1 = -1, comp1 = -1;
	if (db1 != NULL) {
		add1 = cil_add_file(db1, "fuzz", data, size);
		if (add1 == SEPOL_OK) {
			/* This call walks the AST (cil_tree_walk ->
			 * __cil_pre_verify_helper -> __cil_verify_map_class ->
			 * cil_symtab_map -> __verify_map_perm_classperms ->
			 * __cil_verify_classperms) and may build the policydb. */
			comp1 = cil_compile(db1);
			if (comp1 == SEPOL_OK) {
				sepol_policydb_t *pdb = NULL;
				if (cil_build_policydb(db1, &pdb) == SEPOL_OK && pdb != NULL) {
					/* Drive further post-processing paths. */
					(void)sepol_policydb_optimize(pdb);
				}
				sepol_policydb_free(pdb);
			}
		}
	}

	/* --- ANCHOR + METAMORPHIC: a second, independent db on identical bytes. ---
	 * A second fresh parse of the same input must reach the same accept/reject
	 * verdict as the first. The classmapping UAF path is re-entered here from a
	 * distinct object, so if the first compile left the allocator or any shared
	 * global state corrupted, this second run can diverge. */
	struct cil_db *db2 = make_db();
	int add2 = -1, comp2 = -1;
	if (db2 != NULL) {
		add2 = cil_add_file(db2, "fuzz", data, size);
		if (add2 == SEPOL_OK) {
			comp2 = cil_compile(db2);
		}
	}

	/* Oracle: determinism of the parse verdict for byte-identical input on
	 * two freshly-initialised databases. cil_add_file does not depend on any
	 * mutable shared state, so add1 and add2 must agree whenever both dbs
	 * were allocated successfully. */
	if (db1 != NULL && db2 != NULL) {
		if ((add1 == SEPOL_OK) != (add2 == SEPOL_OK)) {
			fprintf(stderr,
				"[oracle:cil_add_file_nondeterministic] "
				"identical input parsed=%d then parsed=%d\n",
				add1, add2);
			abort();
		}
		/* If both parsed, the compile verdict must also agree: a correct,
		 * side-effect-free-across-objects compiler cannot accept one copy
		 * of the input and reject a byte-identical copy. A divergence here
		 * points at cross-object state corruption (e.g. a dangling pointer
		 * from a destroyed classmapping that only sometimes reads garbage). */
		if (add1 == SEPOL_OK && add2 == SEPOL_OK) {
			if ((comp1 == SEPOL_OK) != (comp2 == SEPOL_OK)) {
				fprintf(stderr,
					"[oracle:cil_compile_nondeterministic] "
					"identical input compiled=%d then compiled=%d\n",
					comp1, comp2);
				abort();
			}
		}
	}

	cil_db_destroy(&db1);
	cil_db_destroy(&db2);
	return 0;
}