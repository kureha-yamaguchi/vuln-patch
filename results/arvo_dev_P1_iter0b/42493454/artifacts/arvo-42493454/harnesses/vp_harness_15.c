/*
 * Sibling-bug harness for the heap-use-after-free rooted in
 * __cil_verify_classperms (reached via cil_compile -> cil_post_process ->
 * cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper ->
 * __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
 * __verify_map_perm_classperms).
 *
 * The root cause: classmapping / classpermission / map-class verification
 * walks classperms lists that may reference data destroyed earlier in
 * cil_destroy_data (cil_destroy_classperms_set). The crash frames are NOT
 * changed by the fix, so whatever assumption they make still holds.
 *
 * ANCHOR: keep the reference harness's byte-to-API mapping exactly
 * (cil_add_file(db, "fuzz", data, size) then cil_compile(db)), so the
 * recorded PoC remains a valid seed and drives the same crash path.
 *
 * EXPLORE: diverge from the reference harness by
 *   (1) compiling the SAME parsed input TWICE through two independent
 *       cil_db instances and asserting a metamorphic invariant: the
 *       verification/compile verdict must be deterministic. A fix that
 *       suppresses the UAF symptom but leaves dangling references could
 *       produce nondeterministic success/failure depending on freed-memory
 *       contents — this oracle catches that even when no sanitizer fires.
 *   (2) re-driving a successfully compiled db through cil_build_policydb,
 *       which re-walks the AST (cil_tree_walk via cil_binary_create_*),
 *       exercising the same verified classperms structures a second time.
 *
 * We do NOT re-implement any API and we do NOT replay a constant PoC.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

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
 * Compile a copy of the input and return the compile verdict
 * (SEPOL_OK or an error). This drives the full crash-frame chain:
 *   cil_compile -> cil_post_process -> cil_pre_verify -> cil_tree_walk ->
 *   __cil_pre_verify_helper -> __cil_verify_map_class / __cil_verify_classpermission
 *   -> cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms ->
 *   __cil_verify_classperms.
 */
static int compile_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = build_db();
	int rc;

	if (db == NULL)
		return SEPOL_ERR;

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return SEPOL_ERR;
	}

	rc = cil_compile(db);

	cil_db_destroy(&db);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	enum cil_log_level log_level = CIL_ERR;

	cil_set_log_level(log_level);

	if (size == 0)
		return 0;

	/*
	 * Pass 1 — the ANCHOR run, identical byte mapping to the reference
	 * harness. This is what the seeded PoC drives straight into
	 * __cil_verify_classperms. If the UAF is reachable this frame
	 * fires here.
	 */
	int rc1 = compile_once(data, size);

	/*
	 * Pass 2 — recompile the SAME bytes in a fresh db. A correct
	 * compiler is deterministic for a fixed input: the verdict of the
	 * verification walk must not depend on anything outside the input.
	 * If the two verdicts disagree, the verification walk is reading
	 * state it should not (e.g. memory that was freed and happens to be
	 * reallocated differently between runs) — exactly the class of defect
	 * the reported UAF belongs to, surfaced as a wrong-output oracle.
	 */
	int rc2 = compile_once(data, size);

	if ((rc1 == SEPOL_OK) != (rc2 == SEPOL_OK)) {
		fprintf(stderr,
			"[oracle:deterministic-verify] cil_compile verdict "
			"differs for identical input: rc1=%d rc2=%d\n",
			rc1, rc2);
		abort();
	}

	/*
	 * EXPLORE deeper: if the input compiled cleanly, re-drive the
	 * verified AST through policy-db construction, which walks the same
	 * classperms/class structures again (cil_tree_walk via
	 * cil_binary_create_allocated_pdb). This re-use is a second
	 * opportunity to touch any dangling reference that verification left
	 * behind, along a call path the reference harness only reaches after
	 * optimize/write.
	 */
	if (rc1 == SEPOL_OK) {
		struct cil_db *db = build_db();
		if (db != NULL) {
			if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK &&
			    cil_compile(db) == SEPOL_OK) {
				sepol_policydb_t *pdb = NULL;
				if (cil_build_policydb(db, &pdb) == SEPOL_OK &&
				    pdb != NULL) {
					struct sepol_policy_file *pf = NULL;
					FILE *dev_null = fopen("/dev/null", "w");

					/* best-effort re-walk through write path */
					(void)sepol_policydb_optimize(pdb);
					if (dev_null != NULL &&
					    sepol_policy_file_create(&pf) == 0) {
						sepol_policy_file_set_fp(pf, dev_null);
						(void)sepol_policydb_write(pdb, pf);
						sepol_policy_file_free(pf);
					}
					if (dev_null != NULL)
						fclose(dev_null);
				}
				sepol_policydb_free(pdb);
			}
			cil_db_destroy(&db);
		}
	}

	return 0;
}