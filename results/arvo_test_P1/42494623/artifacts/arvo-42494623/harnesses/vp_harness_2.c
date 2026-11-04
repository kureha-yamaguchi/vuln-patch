#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-route harness for the cil_reset_classpermission heap-use-after-free.
 *
 * Root cause: when an optional block is disabled during cil_resolve_ast,
 * the resolver resets the whole AST (cil_reset_ast -> cil_tree_walk ->
 * __cil_reset_node -> cil_reset_classmapping / cil_reset_classpermissionset
 * -> cil_reset_classperms_list -> cil_reset_classperms_set ->
 * cil_reset_classpermission) over nodes whose referenced classpermission
 * may have been freed/dangling. Any CIL input that ends up walking a
 * classperms list that references a stale classpermission is a sibling.
 *
 * New route vs the generic harness:
 *   - we drive the SAME bytes through a FULL compile + build_policydb path
 *     (cil_build_policydb -> cil_binary_create_allocated_pdb -> cil_tree_walk),
 *     which no accepted harness reaches, BEFORE and
 *   - we perform a SECOND independent compile on a fresh db from the same
 *     bytes, exercising a different call ordering into the reset/resolve
 *     region, acting as an idempotence oracle: two identical inputs compiled
 *     in two fresh databases must agree on success/failure.
 */

static int compile_once(const uint8_t *data, size_t size, int build_pdb)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int ret = -1;

	cil_db_init(&db);
	if (db == NULL)
		return -1;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		ret = -1;
		goto out;
	}

	/* This drives cil_build_ast -> cil_resolve_ast (-> cil_reset_ast on
	 * optional disable) -> the region under test. */
	if (cil_compile(db) != SEPOL_OK) {
		ret = 0; /* compiled-but-failed: a well-defined "reject" */
		goto out;
	}

	/* Route-in: cil_build_policydb -> cil_binary_create_allocated_pdb
	 * -> cil_tree_walk over the (now resolved) AST. Only reachable when
	 * compile succeeded. */
	if (build_pdb) {
		if (cil_build_policydb(db, &pdb) != SEPOL_OK) {
			ret = 2;
			goto out;
		}
		ret = 3; /* fully built */
	} else {
		ret = 1; /* compiled OK */
	}

out:
	if (pdb != NULL)
		sepol_policydb_free(pdb);
	cil_db_destroy(&db);
	return ret;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0 || size > (1u << 20))
		return 0;

	cil_set_log_level(CIL_ERR);

	/* First pass: compile + build the policydb, taking the deeper
	 * cil_binary_create_allocated_pdb -> cil_tree_walk route into the
	 * region. The classpermission/classmapping reset path is exercised
	 * during resolution before we ever reach here. */
	int a = compile_once(data, size, /*build_pdb=*/1);

	/* Second pass: an independent fresh database compiled from the exact
	 * same bytes, without building the policydb. This re-enters the
	 * resolve/reset region through a different call ordering. */
	int b = compile_once(data, size, /*build_pdb=*/0);

	/* Idempotence oracle: two identical inputs compiled in two fresh,
	 * independent cil_db instances must agree on whether the *compile*
	 * stage succeeded. 'a' may be 1/3 (compile ok) or 0 (compile fail);
	 * 'b' is 1 (compile ok) or 0 (compile fail). Reduce to a boolean. */
	int a_compiled = (a == 1 || a == 2 || a == 3);
	int b_compiled = (b == 1);

	if ((a < 0) || (b < 0)) {
		/* allocation / add_file failure is environmental, not a
		 * determinism claim; ignore. */
		return 0;
	}

	if (a_compiled != b_compiled) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical input "
			"compiled inconsistently across fresh databases "
			"(first=%d second=%d)\n", a_compiled, b_compiled);
		abort();
	}

	return 0;
}