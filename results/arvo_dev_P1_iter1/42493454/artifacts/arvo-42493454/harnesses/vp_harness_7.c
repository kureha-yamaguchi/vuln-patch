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
 * Root cause under study:
 *   cil_destroy_classmapping -> cil_destroy_classperms_list -> cil_destroy_classperms_set
 *   frees a classperms_set that is still referenced from a map-class perm datum's
 *   hashtab entry; __cil_verify_classperms later READs through that dangling pointer
 *   during cil_post_process/cil_pre_verify.
 *
 * This harness does NOT walk the already-covered single-compile path to the anchored
 * crash as its sole behaviour. Instead it drives the SAME input bytes through TWO
 * independent cil_db objects and adds a determinism oracle: a correct compiler must
 * return the same verdict for byte-identical input into fresh databases. A divergence
 * exposes cross-compile state corruption / dangling-reference effects in the
 * classmapping / map-class verification region that ASan does not necessarily flag
 * (e.g. a read of recycled-but-reallocated memory that happens to differ).
 *
 * The first (anchor) compile still passes (data,size) exactly as the reference
 * harness does, so the recorded PoC remains a valid seed and reaches the touched
 * region; the second compile and the oracle are the new evidence.
 */

static int compile_once(const uint8_t *data, size_t size, int build_pdb)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	int result; /* -1 = parse/add failed, 0 = compile failed, 1 = compile ok */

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
		result = -1;
		goto out;
	}

	/* This is the anchored call: cil_compile -> cil_post_process ->
	 * cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper ->
	 * __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms. */
	if (cil_compile(db) != SEPOL_OK) {
		result = 0;
		goto out;
	}

	result = 1;

	if (build_pdb) {
		if (cil_build_policydb(db, &pdb) == SEPOL_OK && pdb != NULL) {
			sepol_policydb_optimize(pdb);
			dev_null = fopen("/dev/null", "w");
			if (dev_null != NULL && sepol_policy_file_create(&pf) == 0) {
				sepol_policy_file_set_fp(pf, dev_null);
				sepol_policydb_write(pdb, pf);
			}
		}
	}

out:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	if (pdb != NULL)
		sepol_policydb_free(pdb);
	if (pf != NULL)
		sepol_policy_file_free(pf);
	return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0 || size > (1u << 20))
		return 0;

	cil_set_log_level(CIL_ERR);

	/*
	 * First compile: full pipeline including policydb build/write. This is the
	 * path that exercises the touched verification region against the PoC.
	 * (On the vulnerable build the PoC UAF fires here; that is expected for the
	 * seed, but the metamorphic value is in cross-run comparison below.)
	 */
	int r1 = compile_once(data, size, 1);

	/*
	 * Second, fully independent compile of the byte-identical input into a brand
	 * new cil_db. Nothing is shared between the two runs: a correct, deterministic
	 * compiler must produce the same verdict. The map-class / classmapping
	 * destruction + verification machinery is heavy with shared-ownership of
	 * classperms lists; if run 1 corrupted a global allocator / recycled chunk
	 * state in a way that changes run 2's verdict, that is a genuine sibling
	 * defect of the same root cause (dangling / aliased classperms ownership)
	 * even when ASan stays silent.
	 */
	int r2 = compile_once(data, size, 0);

	if (r1 >= 0 && r2 >= 0 && r1 != r2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical input produced "
			"different verdicts across fresh cil_db objects: run1=%d run2=%d\n",
			r1, r2);
		abort();
	}

	/*
	 * Third compile: same input again, this time also building the policydb, to
	 * exercise the region a third time and catch verdict instability that only
	 * shows when the post-db / binary path runs between attempts.
	 */
	int r3 = compile_once(data, size, 1);

	if (r1 >= 0 && r3 >= 0 && r1 != r3) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] verdict changed on repeated "
			"compile of identical input: run1=%d run3=%d\n",
			r1, r3);
		abort();
	}

	return 0;
}