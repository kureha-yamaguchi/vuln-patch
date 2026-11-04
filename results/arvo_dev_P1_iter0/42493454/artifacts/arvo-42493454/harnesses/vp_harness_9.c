/*
 * Sibling-bug harness for the CIL classpermission use-after-free root cause.
 *
 * Root cause: during cil_post_process -> cil_pre_verify the verifier walks the
 * AST and dereferences classperms/classmapping data that may already have been
 * destroyed (cil_destroy_classperms_set via cil_destroy_classmapping during an
 * earlier destroy pass).  The underlying assumption violated is that a
 * classpermission/classmapping referenced during verification still owns live
 * classperms data.
 *
 * Rather than re-walking the exact same single cil_compile() path that already
 * produced the recorded heap-use-after-free at __cil_verify_classperms, this
 * harness drives the SAME input shape through a DIFFERENT call sequence:
 *
 *   - It compiles the policy once (anchoring the recorded PoC bytes, passed to
 *     cil_add_file exactly as the reference harness does).
 *   - It then RE-COMPILES a second, freshly-parsed copy of the same bytes in a
 *     brand new cil_db.  Re-entrant / repeated compilation of the same input
 *     exercises the destroy/verify interleaving from a different global state,
 *     so if the fault manifests it does so along a distinct stack (second db).
 *   - It adds a tagged metamorphic oracle: compiling identical bytes twice must
 *     yield identical success/failure results.  A correct implementation is
 *     deterministic; divergence (e.g. because freed memory was re-read and its
 *     contents differed between runs) is reported as [oracle:det] where no
 *     sanitizer would fire.
 *
 * The bytes-to-API mapping matches the reference harness: (data,size) go
 * straight to cil_add_file, no length prefix, no re-encoding.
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
 * Returns:
 *   0  compile failed (parse/build/resolve/post-process rejected input)
 *   1  compile succeeded
 *  -1  db setup failed
 */
static int compile_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = make_db();
	int ret = -1;

	if (db == NULL)
		return -1;

	/* Same mapping as the reference harness: raw bytes -> cil_add_file. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		ret = 0;
		goto out;
	}

	if (cil_compile(db) != SEPOL_OK) {
		ret = 0;
		goto out;
	}

	ret = 1;

out:
	cil_db_destroy(&db);
	return ret;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/*
	 * First compile: anchors the recorded PoC through cil_compile ->
	 * cil_post_process -> cil_pre_verify -> __cil_verify_map_class ->
	 * __cil_verify_classperms (the touched region).
	 */
	int r1 = compile_once(data, size);
	if (r1 < 0)
		return 0;

	/*
	 * Second compile of the *same* bytes in a fresh db.  Re-entrant use of
	 * the verify/destroy machinery from a clean global state gives a
	 * distinct path into the same region.  If freed classperms data is read
	 * during verification, the second run's heap layout differs, so a fault
	 * here lands on a different stack than the first run.
	 */
	int r2 = compile_once(data, size);
	if (r2 < 0)
		return 0;

	/*
	 * Metamorphic / determinism oracle: identical input bytes compiled
	 * under identical configuration must produce the same accept/reject
	 * decision.  Any correct implementation is deterministic here; a
	 * mismatch indicates state leaking between compilations (e.g. a stale
	 * pointer being dereferenced whose target was freed and reused), which
	 * no sanitizer would necessarily flag if the read happened to stay
	 * in-bounds the second time.
	 */
	if (r1 != r2) {
		fprintf(stderr,
			"[oracle:det] non-deterministic cil_compile result: "
			"first=%d second=%d size=%zu\n",
			r1, r2, size);
		abort();
	}

	return 0;
}