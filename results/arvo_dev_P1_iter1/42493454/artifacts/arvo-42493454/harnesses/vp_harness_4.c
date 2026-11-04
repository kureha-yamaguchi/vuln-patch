/*
 * Variant-analysis harness for the cil classpermission/map-class verify path.
 *
 * Root cause under study: __cil_verify_classperms() walks classperms lists
 * that may reference data already freed during AST destruction
 * (cil_destroy_classperms_set / cil_destroy_classmapping).  The reference
 * harness reaches the fault by a single straight cil_compile() run.
 *
 * This harness anchors on the same bytes-to-API mapping (cil_add_file +
 * cil_compile), but EXPLORES differently:
 *
 *   - It first runs a *second, independent* compile of the same bytes on a
 *     fresh db, and records whether compilation succeeds.  This drives the
 *     parse/build/resolve/post pipeline (cil_build_ast, cil_resolve_ast,
 *     cil_fqn_qualify, cil_post_process, cil_pre_verify, cil_symtab_map,
 *     hashtab_map, __cil_verify_map_class ...) before the anchor and lets us
 *     assert a metamorphic DETERMINISM relation:
 *
 *       Compiling identical input twice must yield identical success/failure.
 *
 *     A use-after-free or stale-pointer read inside the verify walk can make
 *     the two runs disagree without any sanitizer necessarily firing on the
 *     non-crashing of the two.  That disagreement is reported via
 *     [oracle:compile_determinism].
 *
 *   - It then drives the anchor path (binary build + write) on the primary db
 *     so the original region is still exercised.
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

/* Run a full compile of the same input on a fresh db; return 1 on success. */
static int try_compile(const uint8_t *data, size_t size)
{
	struct cil_db *db = make_db();
	int ok = 0;

	if (db == NULL)
		return -1;

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return 0;
	}

	if (cil_compile(db) == SEPOL_OK)
		ok = 1;

	cil_db_destroy(&db);
	return ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	enum cil_log_level log_level = CIL_ERR;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_set_log_level(log_level);

	if (size == 0 || size > (1u << 22))
		return 0;

	/*
	 * EXPLORE-BEFORE-ANCHOR:
	 *   Two independent compiles of the SAME bytes.  This runs the entire
	 *   verify/post region (the crash region) twice on separate dbs.
	 *
	 *   On the vulnerable build, the recorded PoC crashes inside the first
	 *   of these before we reach the determinism oracle -- that is expected;
	 *   the point of the second compile is for the FIXED build, where it
	 *   catches residual nondeterminism caused by a symptom-only fix (e.g.
	 *   one that silences the UAF on one path but leaves a divergent verify
	 *   result on another).
	 */
	int r1 = try_compile(data, size);
	int r2 = try_compile(data, size);

	if (r1 >= 0 && r2 >= 0 && r1 != r2) {
		fprintf(stderr,
			"[oracle:compile_determinism] identical input compiled "
			"differently across two fresh dbs: first=%d second=%d\n",
			r1, r2);
		abort();
	}

	/*
	 * ANCHOR: original bytes-to-API mapping, driven deeper than the
	 * reference harness so the crash region is still reached on the
	 * vulnerable build and the full backend runs on the fixed build.
	 */
	db = make_db();
	if (db == NULL)
		goto exit;

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);

	if (sepol_policydb_write(pdb, pf) != 0)
		goto exit;

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}