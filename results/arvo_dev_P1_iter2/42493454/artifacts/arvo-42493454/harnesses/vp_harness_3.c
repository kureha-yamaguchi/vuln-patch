#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Compile the same bytes into a fresh db, return the cil_compile rc.
 * This drives the input through cil_add_file -> cil_compile ->
 * cil_post_process -> cil_pre_verify -> cil_tree_walk ->
 * __cil_pre_verify_helper -> __cil_verify_map_class ->
 * cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms ->
 * __cil_verify_classperms, the full region named in the crash. */
static int compile_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	int rc = -1;

	cil_db_init(&db);
	if (db == NULL)
		return -2;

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
		return -3;
	}

	/* This is the anchored call that carries the PoC into the vulnerable
	 * region. On the vulnerable build it faults here; on the fixed build it
	 * returns a stable rc that we cross-check below. */
	rc = cil_compile(db);

	cil_db_destroy(&db);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* First route into the region: fresh db, fresh parse, full compile. */
	int rc1 = compile_once(data, size);

	/* Second, independent route into the same region with the SAME bytes.
	 * cil_compile destroys the parse tree and mutates/destroys AST nodes as
	 * it goes (that is exactly where the freed classmapping comes from). A
	 * correct, deterministic compiler must produce the same success/failure
	 * verdict for identical input built into an independent database.
	 *
	 * If the two runs disagree, something about the destruction ordering in
	 * the classperms / classmapping teardown made the verification result
	 * depend on freed or shared state -- a sibling of the reported UAF that
	 * may not crash under ASan on every run. */
	int rc2 = compile_once(data, size);

	/* Normalise: only the SUCCESS/FAILURE boolean is a true invariant of a
	 * correct implementation; specific error codes may legitimately vary. */
	int ok1 = (rc1 == SEPOL_OK);
	int ok2 = (rc2 == SEPOL_OK);

	/* Guard: only report when both runs actually reached cil_compile (i.e.
	 * setup/parse-add succeeded), so a rejected input never yields a false
	 * positive. compile_once returns negative sentinels for pre-compile
	 * failures. */
	if (rc1 >= -1 && rc2 >= -1) {
		if (ok1 != ok2) {
			fprintf(stderr,
				"[oracle:cil_compile_determinism] identical input "
				"produced divergent compile verdicts: rc1=%d rc2=%d\n",
				rc1, rc2);
			abort();
		}
	}

	return 0;
}