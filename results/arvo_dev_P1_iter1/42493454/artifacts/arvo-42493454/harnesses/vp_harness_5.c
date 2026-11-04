#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Root cause under study:
 *   __cil_verify_classperms() (reached via cil_compile -> cil_post_process ->
 *   cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper ->
 *   __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
 *   __verify_map_perm_classperms) dereferences cmp->classperms belonging to a
 *   cil_perm whose owning classmapping may have been destroyed
 *   (cil_destroy_classperms_set / cil_destroy_classmapping) -> heap-use-after-free.
 *
 * Existing harnesses already reproduce the UAF by a single cil_compile() on the
 * PoC. To add NEW evidence this harness:
 *   (1) builds TWO independent cil_db objects from the SAME fuzzed bytes,
 *   (2) compiles the first (anchor -- re-finds the crash on the vulnerable build
 *       only if lifetime is still broken),
 *   (3) compiles the second along the same path,
 *   (4) applies a DETERMINISM / IDEMPOTENCE oracle: two independent compilations
 *       of identical source bytes MUST agree on success/failure. A fix that only
 *       suppresses the symptom while leaving verification reading
 *       state-dependent-on-freed-memory could diverge -- a bug no sanitizer
 *       reports as long as nothing is actually read out of bounds.
 */

static struct cil_db *build_db(void)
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

/*
 * Run the parse+compile path on a copy of (data,size). Returns:
 *   -1 : could not even add the file (rejected before compile)
 *    0 : cil_compile failed (SEPOL_ERR)
 *    1 : cil_compile succeeded
 * If it succeeds we also exercise cil_build_policydb to drive more of the
 * region (cil_binary_create_allocated_pdb, cil_booleanif_to_policydb, ...).
 */
static int run_once(const uint8_t *data, size_t size, int build_pdb)
{
	struct cil_db *db = build_db();
	if (db == NULL)
		return -1;

	int result;
	if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK) {
		result = -1;
		goto out;
	}

	/* ANCHOR: this is the call whose post-process walk reaches
	 * __cil_verify_classperms via the map-class symtab walk. */
	if (cil_compile(db) != SEPOL_OK) {
		result = 0;
		goto out;
	}

	result = 1;

	if (build_pdb) {
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db, &pdb) == SEPOL_OK && pdb != NULL) {
			/* touch optimize/write paths for extra coverage */
			if (sepol_policydb_optimize(pdb) == SEPOL_OK) {
				struct sepol_policy_file *pf = NULL;
				FILE *dn = fopen("/dev/null", "w");
				if (dn != NULL) {
					if (sepol_policy_file_create(&pf) == 0) {
						sepol_policy_file_set_fp(pf, dn);
						sepol_policydb_write(pdb, pf);
						sepol_policy_file_free(pf);
					}
					fclose(dn);
				}
			}
		}
		sepol_policydb_free(pdb);
	}

out:
	cil_db_destroy(&db);
	return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0 || size > (1u << 20))
		return 0;

	cil_set_log_level(CIL_ERR);

	/* Copy the fuzzed bytes so both runs see byte-identical, independent input;
	 * keep the reference harness's bytes-to-API mapping (raw buffer + length,
	 * no re-encoding) so the recorded PoC remains a valid seed. */
	uint8_t *buf_a = (uint8_t *)malloc(size);
	uint8_t *buf_b = (uint8_t *)malloc(size);
	if (buf_a == NULL || buf_b == NULL) {
		free(buf_a);
		free(buf_b);
		return 0;
	}
	memcpy(buf_a, data, size);
	memcpy(buf_b, data, size);

	/* First run drives the full binary path too (new entry paths before the
	 * post-process verify of the second run). */
	int r1 = run_once(buf_a, size, 1);

	/* Second, independent run of the SAME bytes -- pure compile path. */
	int r2 = run_once(buf_b, size, 0);

	/*
	 * DETERMINISM ORACLE:
	 * Two independent compilations of identical source bytes must reach the
	 * same verdict. Both -1 (rejected at add_file), both 0 (compile failed),
	 * or both >=0-and-equal. If one succeeds and the other fails, the compiler
	 * made a decision influenced by state that is not a pure function of the
	 * input -- the classic fingerprint of reading lifetime-dependent (freed)
	 * memory during verification, which is exactly the root cause here.
	 *
	 * Note: r1 built a policydb and r2 did not, but cil_compile() itself must
	 * be deterministic regardless; its pass/fail cannot depend on a later
	 * build step, so comparing the compile verdicts is sound.
	 */
	if (r1 != r2) {
		fprintf(stderr,
			"[oracle:compile-determinism] identical CIL bytes gave "
			"divergent cil_compile verdicts: run1=%d run2=%d\n",
			r1, r2);
		abort();
	}

	free(buf_a);
	free(buf_b);
	return 0;
}