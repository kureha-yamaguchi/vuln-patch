#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Run one full compile cycle on a freshly-built db from (data,size).
 * Returns the cil_compile result code (or a sentinel if earlier setup failed). */
static int run_compile_cycle(const uint8_t *data, size_t size, int *built_ok)
{
	struct cil_db *db = NULL;
	int rc_compile = -1000;

	*built_ok = 0;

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
		return rc_compile;
	}

	*built_ok = 1;

	/* This is the anchored call: cil_compile -> cil_resolve_ast ->
	 * cil_reset_ast -> cil_tree_walk -> __cil_reset_node ->
	 * cil_reset_classmapping / cil_reset_classpermission ->
	 * cil_reset_classperms_list -> cil_reset_classperms_set. */
	rc_compile = cil_compile(db);

	cil_db_destroy(&db);
	return rc_compile;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0 || size > (1u << 20))
		return 0;

	int built_a = 0, built_b = 0;

	/* First cycle: the anchored route. On the vulnerable build the known
	 * UAF fires here and nothing below runs. On the fixed build this
	 * returns and we proceed to the metamorphic check. */
	int rc_a = run_compile_cycle(data, size, &built_a);

	/* Second independent cycle on the SAME bytes. A correct implementation
	 * is deterministic: parsing+building+resolving the identical input in a
	 * fresh db must yield the same success/failure classification. This
	 * re-entrant route (two complete compile cycles, two fresh dbs) is not
	 * exercised by the single-shot reference harness, and it drives the
	 * reset/resolve machinery twice -- a different path into the touched
	 * region's state handling. */
	int rc_b = run_compile_cycle(data, size, &built_b);

	/* Only compare when both cycles got as far as a real compile attempt
	 * (i.e. the AST was built from identical bytes). */
	if (built_a && built_b) {
		int ok_a = (rc_a == SEPOL_OK);
		int ok_b = (rc_b == SEPOL_OK);

		if (ok_a != ok_b) {
			fprintf(stderr,
				"[oracle:compile-determinism] identical input compiled "
				"to different results: rc_a=%d rc_b=%d\n",
				rc_a, rc_b);
			abort();
		}
	}

	return 0;
}