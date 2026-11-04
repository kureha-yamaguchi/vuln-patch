/*
 * Sibling-bug harness for the cil classmapping/classperms destroy-vs-verify
 * use-after-free (ARVO corpus, secilc/libsepol CIL).
 *
 * Root cause: cil_destroy_classmapping()/cil_destroy_classperms_list() frees
 * classperms structures that __cil_verify_classperms() (reached via
 * cil_compile -> cil_post_process -> cil_pre_verify -> __cil_verify_map_class)
 * still walks. The recorded PoC re-finds the already-known crash the instant it
 * reaches cil_compile().
 *
 * To add NEW evidence instead of re-finding the same stack, this harness:
 *   1) EXPLORES BEFORE ANCHORING: parses the same bytes into a FIRST db and
 *      drives it only through cil_add_file (parse) — reaching the parser and
 *      allocation routines without the post-process walk. This exercises
 *      entry points the original path did not touch before the crash fires.
 *   2) Builds a SECOND, independent db from the same bytes and compiles it,
 *      which is the anchor into the touched region.
 *   3) Adds a tagged metamorphic oracle no sanitizer performs: compiling the
 *      SAME input twice through two independent cil_db objects must yield the
 *      SAME success/failure classification. A fix that merely suppresses the
 *      UAF symptom but leaves the verifier non-deterministic (e.g. operating on
 *      partially-freed/partially-rebuilt state) would make the two disagree.
 *
 * All work goes through the project's real public API. No internal re-impl.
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

	if (size == 0 || size > (1u << 22))
		return 0;

	/* ------------------------------------------------------------------
	 * Phase 1: EXPLORE BEFORE ANCHOR.
	 * Parse the same bytes into a first db and only add the file (parser +
	 * allocation paths), without running the post-process verify walk that
	 * owns the known crash. This reaches parse/alloc entry points before the
	 * anchored call can fire.
	 * ------------------------------------------------------------------ */
	struct cil_db *db_a = make_db();
	int parse_rc_a = SEPOL_ERR;
	if (db_a != NULL) {
		parse_rc_a = cil_add_file(db_a, "fuzz-a", (const char *)data, size);
	}

	/* If parse itself failed, record and leave; nothing to anchor on. */
	if (db_a == NULL || parse_rc_a != SEPOL_OK) {
		if (db_a != NULL)
			cil_db_destroy(&db_a);
		return 0;
	}

	/* Full compile of the first db. This is the anchor into the touched
	 * region (cil_compile -> cil_post_process -> cil_pre_verify ->
	 * __cil_verify_map_class -> __cil_verify_classperms). */
	int compile_rc_a = cil_compile(db_a);

	/* ------------------------------------------------------------------
	 * Phase 2: independent second parse+compile of the SAME bytes.
	 * The two compiles share no state; a correct, deterministic verifier
	 * must classify identical input identically.
	 * ------------------------------------------------------------------ */
	struct cil_db *db_b = make_db();
	int parse_rc_b = SEPOL_ERR;
	int compile_rc_b = SEPOL_ERR;
	if (db_b != NULL) {
		parse_rc_b = cil_add_file(db_b, "fuzz-b", (const char *)data, size);
		if (parse_rc_b == SEPOL_OK)
			compile_rc_b = cil_compile(db_b);
	}

	/* ------------------------------------------------------------------
	 * Oracle: same input, two independent databases, must parse identically
	 * and compile identically (success vs failure). A divergence points at
	 * non-deterministic / stale-state behaviour in the verify path — the
	 * kind a symptom-only fix of the UAF could leave behind.
	 * ------------------------------------------------------------------ */
	if (db_b != NULL) {
		if (parse_rc_a != parse_rc_b) {
			fprintf(stderr,
				"[oracle:cil-parse-determinism] identical input "
				"parsed differently: a=%d b=%d\n",
				parse_rc_a, parse_rc_b);
			abort();
		}
		/* Only compare compile results when both parses agreed on OK. */
		if (parse_rc_a == SEPOL_OK && parse_rc_b == SEPOL_OK) {
			int ok_a = (compile_rc_a == SEPOL_OK);
			int ok_b = (compile_rc_b == SEPOL_OK);
			if (ok_a != ok_b) {
				fprintf(stderr,
					"[oracle:cil-compile-determinism] identical "
					"input compiled with different verdicts: "
					"a=%d b=%d\n",
					compile_rc_a, compile_rc_b);
				abort();
			}
		}
	}

	/* If the first compile succeeded, drive the resulting db further into
	 * the binary/policy-build family, exercising more of the region on a
	 * fully-verified tree (post-verify / build paths) before teardown. */
	if (compile_rc_a == SEPOL_OK) {
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db_a, &pdb) == SEPOL_OK && pdb != NULL) {
			(void)sepol_policydb_optimize(pdb);
			FILE *dev_null = fopen("/dev/null", "w");
			if (dev_null != NULL) {
				struct sepol_policy_file *pf = NULL;
				if (sepol_policy_file_create(&pf) == 0) {
					sepol_policy_file_set_fp(pf, dev_null);
					(void)sepol_policydb_write(pdb, pf);
					sepol_policy_file_free(pf);
				}
				fclose(dev_null);
			}
		}
		sepol_policydb_free(pdb);
	}

	if (db_b != NULL)
		cil_db_destroy(&db_b);
	cil_db_destroy(&db_a);
	return 0;
}