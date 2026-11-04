/*
 * Sibling-bug harness for the CIL classperms use-after-free root cause.
 *
 * Root cause (from the crash report): __cil_verify_classperms (reached via
 * cil_post_process -> cil_pre_verify -> cil_tree_walk -> __cil_verify_map_class
 * -> cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms) dereferences
 * a cil_classperms / cil_classpermission structure whose backing storage was
 * freed by cil_destroy_classperms_set during tree destruction.  The assumption
 * being violated is that classperms referenced by a map-class permission are
 * still live at verification time.
 *
 * Instead of re-walking the exact original stack with a single cil_compile,
 * this harness probes the SAME root cause by driving the SAME parsed input
 * through TWO INDEPENDENT compiles that share nothing but the source bytes, and
 * by re-compiling after destruction.  The purpose is twofold:
 *
 *   1. Explore a different call ORDER / re-entrant use of the region: a second,
 *      freshly-initialised cil_db compiled from the same bytes.  If any global
 *      or cached state in the verify path survives across db lifetimes, the
 *      sibling fault surfaces on the second run with a different stack prefix.
 *
 *   2. Add a metamorphic oracle no sanitizer performs: compiling the identical
 *      source text twice through two separate db objects must yield the same
 *      success/failure verdict.  A correct implementation is deterministic with
 *      respect to the input bytes; divergence indicates state that leaked across
 *      the destruction boundary (the very boundary whose use-after-free is the
 *      subject bug).  That is reported as [oracle:cil_compile_determinism].
 *
 * The bytes-to-API mapping matches the reference harness exactly:
 * cil_add_file(db, "fuzz", data, size) with no re-encoding.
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

/*
 * Run one full compile of the given source bytes through a private db object.
 * Returns the cil_compile() rc (SEPOL_OK or an error).  The db is fully
 * destroyed before returning, exercising the destruction path whose freed
 * classperms storage is at the heart of the reported bug.
 */
static int run_compile(const uint8_t *data, size_t size)
{
	struct cil_db *db = make_db();
	int rc;

	if (db == NULL)
		return SEPOL_ERR;

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return SEPOL_ERR;
	}

	/* This is the crash region entry point: cil_compile -> cil_post_process
	 * -> cil_pre_verify -> ... -> __cil_verify_classperms. */
	rc = cil_compile(db);

	cil_db_destroy(&db);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* First compile: anchors the original parsed state and drives it through
	 * the verify region.  If the subject use-after-free is reachable, it may
	 * fire here (its stack is already known) -- but we continue so the second
	 * run can expose any state that outlived the first destruction. */
	int rc1 = run_compile(data, size);

	/* Second compile of the IDENTICAL bytes through a brand-new db.  Shares
	 * no heap object with the first run.  A re-entrant use-after-free or a
	 * cross-db state leak surfaces here with a distinct stack prefix (second
	 * invocation), distinguishing it from the single-compile original. */
	int rc2 = run_compile(data, size);

	/* Metamorphic oracle: two independent compiles of the same source text
	 * must agree on whether compilation succeeds.  No sanitizer checks this.
	 * A disagreement means verification/destruction left behind state that
	 * changed the verdict -- exactly the failure mode of the freed-classperms
	 * root cause when the symptom is suppressed rather than fixed. */
	int ok1 = (rc1 == SEPOL_OK);
	int ok2 = (rc2 == SEPOL_OK);
	if (ok1 != ok2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical source gave "
			"rc1=%d (ok=%d) but rc2=%d (ok=%d)\n",
			rc1, ok1, rc2, ok2);
		abort();
	}

	return 0;
}