/*
 * Variant-analysis harness for the CIL classperms use-after-free root cause.
 *
 * Root cause (from the crash report): __cil_verify_classperms() walks the
 * classperms list reachable from a map-class permission during cil_pre_verify
 * (inside cil_compile -> cil_post_process -> cil_pre_verify). The datum it
 * dereferences was already freed by cil_destroy_classperms_set /
 * cil_destroy_classmapping via cil_destroy_data during tree teardown. The
 * underlying assumption those frames make is that every classperms/classmapping
 * datum still points at live memory when the verify walk re-visits it.
 *
 * The original crash is found by simply running cil_compile on the PoC. To add
 * NEW evidence rather than re-finding that crash, this harness:
 *
 *   (a) anchors on the exact bytes->API mapping of the reference harness
 *       (cil_add_file(db, "fuzz", data, size) then cil_compile), so the PoC
 *       seed still exercises the vulnerable path, AND
 *
 *   (b) drives the SAME parsed input through a DIFFERENT call sequence:
 *       it compiles TWICE into two independent cil_db objects built from the
 *       same source bytes, and cross-checks an invariant that must hold for any
 *       correct implementation -- compilation of identical input must be
 *       deterministic in its success/failure verdict. A fix that merely
 *       suppresses the UAF symptom (e.g. by nulling a pointer only on the first
 *       pass, or by tolerating freed memory nondeterministically) would show up
 *       here as a determinism oracle violation where no sanitizer fires.
 *
 *       It also re-drives the first db through cil_build_policydb after a
 *       successful compile, giving the post-verify / binary path another chance
 *       to re-walk the same (possibly stale) classperms structures.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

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

	/* ---- First compile: identical bytes->API mapping as the reference
	 * harness, so the recorded PoC still drives the vulnerable
	 * cil_compile -> cil_post_process -> cil_pre_verify ->
	 * __cil_verify_map_class -> __cil_verify_classperms path. ---- */
	struct cil_db *db1 = make_db();
	if (db1 == NULL)
		return 0;

	int add1 = cil_add_file(db1, "fuzz", data, size);
	int comp1 = SEPOL_ERR;
	if (add1 == SEPOL_OK)
		comp1 = cil_compile(db1);

	/* ---- Second compile: SAME source bytes, a fresh, independent db.
	 * This re-walks the same classperms/classmapping shapes along the
	 * verify path a second time. Any difference in the compile verdict for
	 * byte-identical input indicates nondeterminism rooted in stale memory
	 * or order-dependent teardown -- a sibling of the reported UAF that no
	 * sanitizer flags on its own. ---- */
	struct cil_db *db2 = make_db();
	int comp2 = SEPOL_ERR;
	int add2 = SEPOL_ERR;
	if (db2 != NULL) {
		add2 = cil_add_file(db2, "fuzz", data, size);
		if (add2 == SEPOL_OK)
			comp2 = cil_compile(db2);
	}

	/* Determinism oracle: only meaningful when both files were accepted by
	 * the parser (cil_add_file succeeded), so we never report a false
	 * positive on input the library rejected up front. */
	if (add1 == SEPOL_OK && add2 == SEPOL_OK) {
		int ok1 = (comp1 == SEPOL_OK);
		int ok2 = (comp2 == SEPOL_OK);
		if (ok1 != ok2) {
			fprintf(stderr,
				"[oracle:compile-determinism] cil_compile gave "
				"different verdicts for identical input "
				"(first=%d second=%d)\n", comp1, comp2);
			abort();
		}
	}

	/* ---- If the first compile succeeded, push the SAME verified state
	 * further into the binary-generation path, which re-traverses the AST
	 * (cil_tree_walk) and the resolved classperms structures again. This
	 * opens a different stack into the touched region than the pure
	 * cil_compile path. ---- */
	sepol_policydb_t *pdb = NULL;
	if (comp1 == SEPOL_OK) {
		if (cil_build_policydb(db1, &pdb) == SEPOL_OK) {
			(void)sepol_policydb_optimize(pdb);
		}
	}

	if (pdb != NULL)
		sepol_policydb_free(pdb);
	cil_db_destroy(&db1);
	cil_db_destroy(&db2);

	return 0;
}