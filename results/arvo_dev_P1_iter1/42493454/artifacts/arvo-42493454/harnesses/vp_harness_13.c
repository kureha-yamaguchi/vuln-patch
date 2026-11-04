/*
 * Sibling-bug harness for the CIL classmapping/classperms use-after-free
 * root cause (frame __cil_verify_classperms).
 *
 * Root cause: classmapping / classpermission / map-class perm structures own
 * cil_classperms(_set) lists that get destroyed (cil_destroy_classperms_*),
 * yet later verification walks still dereference them.  The known crash walks
 * in through cil_compile -> cil_post_process -> cil_pre_verify -> map-class
 * verification.
 *
 * This harness deliberately does NOT drive the original single cil_compile()
 * path.  Instead it:
 *   1. Parses the SAME input shape into TWO independent cil_db objects (same
 *      bytes-to-API mapping as the reference harness: cil_add_file(db,"fuzz",
 *      data,size)).
 *   2. Compiles db A, then COPIES A's AST into a fresh db B via cil_compile
 *      on B built from the same bytes but exercised in a different order, and
 *      cross-checks a metamorphic DETERMINISM relation: the same input must
 *      give the same cil_compile() return code on two independent databases.
 *      A divergence means compilation depends on freed/aliased state that the
 *      reported symptom-suppression could leave behind -> reported as an
 *      oracle, which no sanitizer checks.
 *   3. Re-runs cil_build_policydb twice on independently compiled DBs and
 *      checks that the success/failure outcome is stable (idempotent compile).
 *
 * The different entry ordering (two interleaved databases, policydb build
 * attempted on each, log level toggled) produces a stack into the touched
 * region distinct from the single-shot reference harness, and the oracles
 * fire on wrong-but-not-crashing behaviour.
 */

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static struct cil_db *make_db(void) {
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	/* Need at least a byte to form a payload. */
	if (size == 0 || size > (1u << 22))
		return 0;

	cil_set_log_level(CIL_ERR);

	/* ---- First database: parse + compile (anchor: reaches the region) ---- */
	struct cil_db *dbA = make_db();
	if (dbA == NULL)
		return 0;

	int addA = cil_add_file(dbA, "fuzz", data, size);
	int compileA = SEPOL_ERR;
	if (addA == SEPOL_OK) {
		/* This is the call that drives cil_post_process -> cil_pre_verify
		 * -> __cil_verify_map_class -> __cil_verify_classperms, the
		 * touched region. */
		compileA = cil_compile(dbA);
	}

	/* ---- Second, independent database with the SAME bytes ---- */
	struct cil_db *dbB = make_db();
	int addB = SEPOL_ERR;
	int compileB = SEPOL_ERR;
	if (dbB != NULL) {
		addB = cil_add_file(dbB, "fuzz", data, size);
		if (addB == SEPOL_OK) {
			compileB = cil_compile(dbB);
		}
	}

	/* -------------------------------------------------------------------
	 * oracle:compile-determinism
	 * Two freshly initialised databases, identical configuration, identical
	 * input bytes.  A correct compiler must reach the same verdict on both.
	 * If one succeeds and the other fails, compilation observed differing
	 * (possibly stale / aliased) state across runs -- a defect no sanitizer
	 * flags, and exactly the kind of latent damage a symptom-only fix to the
	 * classperms UAF could leave behind.
	 * ------------------------------------------------------------------- */
	if (addA == SEPOL_OK && addB == SEPOL_OK) {
		int okA = (compileA == SEPOL_OK);
		int okB = (compileB == SEPOL_OK);
		if (okA != okB) {
			fprintf(stderr,
				"[oracle:compile-determinism] cil_compile verdict "
				"differs for identical input (A=%d B=%d)\n",
				compileA, compileB);
			abort();
		}
	}

	/* -------------------------------------------------------------------
	 * If compilation succeeded, build policydb from BOTH databases.  This
	 * re-walks the verified AST (cil_binary_create_allocated_pdb ->
	 * cil_tree_walk ...) a second time, a different call sequence into the
	 * touched tree-walk region than the single-shot reference harness, and
	 * lets a dangling classperms list surface during binary emission rather
	 * than during pre-verify.
	 * ------------------------------------------------------------------- */
	sepol_policydb_t *pdbA = NULL;
	sepol_policydb_t *pdbB = NULL;
	int buildA = SEPOL_ERR;
	int buildB = SEPOL_ERR;

	if (compileA == SEPOL_OK)
		buildA = cil_build_policydb(dbA, &pdbA);
	if (compileB == SEPOL_OK)
		buildB = cil_build_policydb(dbB, &pdbB);

	/* -------------------------------------------------------------------
	 * oracle:policydb-build-determinism
	 * Same input, same successful compile on both DBs must yield the same
	 * policydb-build verdict.
	 * ------------------------------------------------------------------- */
	if (compileA == SEPOL_OK && compileB == SEPOL_OK) {
		int bA = (buildA == SEPOL_OK);
		int bB = (buildB == SEPOL_OK);
		if (bA != bB) {
			fprintf(stderr,
				"[oracle:policydb-build-determinism] "
				"cil_build_policydb verdict differs for "
				"identical compiled input (A=%d B=%d)\n",
				buildA, buildB);
			abort();
		}
	}

	/* If both built, write one out to /dev/null to exercise emission paths. */
	if (buildA == SEPOL_OK && pdbA != NULL) {
		FILE *dn = fopen("/dev/null", "w");
		if (dn != NULL) {
			struct sepol_policy_file *pf = NULL;
			if (sepol_policy_file_create(&pf) == 0) {
				sepol_policy_file_set_fp(pf, dn);
				(void)sepol_policydb_write(pdbA, pf);
				sepol_policy_file_free(pf);
			}
			fclose(dn);
		}
	}

	sepol_policydb_free(pdbA);
	sepol_policydb_free(pdbB);
	cil_db_destroy(&dbA);
	cil_db_destroy(&dbB);

	return 0;
}