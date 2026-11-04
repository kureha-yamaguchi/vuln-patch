#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static struct cil_db *build_db(const uint8_t *data, size_t size)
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

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}

	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/*
	 * ANCHOR: feed the PoC bytes to cil_add_file exactly as the reference
	 * harness does (no re-encoding, no length prefix). cil_compile drives
	 * the same cil_post_process -> cil_pre_verify -> __cil_verify_map_class
	 * -> __verify_map_perm_classperms -> __cil_verify_classperms region.
	 *
	 * EXPLORE/ORACLE: build TWO independent databases from the identical
	 * input bytes and compile each. The compile result is a pure function
	 * of the input; any correct implementation must return the same rc for
	 * identical input regardless of allocator/heap state. If the two runs
	 * disagree, that signals the verifier walked freed-and-reused memory
	 * whose contents differ between runs (the stale classperms pointer from
	 * cil_destroy_classmapping) -- a sibling symptom of the same root cause
	 * that no sanitizer flags when the freed region happens to still hold a
	 * plausible-looking value.
	 */

	struct cil_db *db1 = build_db(data, size);
	if (db1 == NULL)
		return 0;

	int rc1 = cil_compile(db1);

	struct cil_db *db2 = build_db(data, size);
	if (db2 == NULL) {
		cil_db_destroy(&db1);
		return 0;
	}

	int rc2 = cil_compile(db2);

	/* Normalise: we only care whether compile succeeded or failed. */
	int ok1 = (rc1 == SEPOL_OK);
	int ok2 = (rc2 == SEPOL_OK);

	if (ok1 != ok2) {
		fprintf(stderr,
			"[oracle:compile-determinism] identical input produced "
			"divergent cil_compile outcomes: run1_ok=%d (rc=%d) "
			"run2_ok=%d (rc=%d) -- verifier likely read "
			"freed/reused classperms memory\n",
			ok1, rc1, ok2, rc2);
		abort();
	}

	/*
	 * If both compiled successfully, push each DB one step further through
	 * the same region via cil_build_policydb. A stale classperms reference
	 * surviving verification can resurface during binary emission; driving
	 * both and comparing success keeps the determinism oracle alive on the
	 * post-verify path too.
	 */
	if (ok1 && ok2) {
		sepol_policydb_t *pdb1 = NULL;
		sepol_policydb_t *pdb2 = NULL;

		int b1 = cil_build_policydb(db1, &pdb1);
		int b2 = cil_build_policydb(db2, &pdb2);

		int bok1 = (b1 == SEPOL_OK);
		int bok2 = (b2 == SEPOL_OK);

		if (bok1 != bok2) {
			fprintf(stderr,
				"[oracle:policydb-determinism] identical input "
				"produced divergent cil_build_policydb outcomes: "
				"run1_ok=%d run2_ok=%d\n", bok1, bok2);
			abort();
		}

		sepol_policydb_free(pdb1);
		sepol_policydb_free(pdb2);
	}

	cil_db_destroy(&db1);
	cil_db_destroy(&db2);

	return 0;
}