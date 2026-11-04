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
 * H4 route: cil_destroy_classmapping dangling-classperms root cause.
 *
 * New evidence strategy:
 *   - Keep the reference harness byte-to-API mapping EXACTLY: (data,size)
 *     handed verbatim to cil_add_file(..., "fuzz", data, size), so the
 *     recorded PoC still drives cil_compile -> cil_post_process ->
 *     cil_pre_verify -> cil_tree_walk -> __cil_verify_map_class ->
 *     __verify_map_perm_classperms -> __cil_verify_classperms exactly.
 *
 *   - DIFFERENT ROUTE / NEW CALL: after a successful compile we exercise
 *     cil_write_policy_conf (reaches cil_te_rules_to_policy / cil_tree_walk,
 *     a tree-walk path distinct from the binary build path), AND we run the
 *     SAME fuzz bytes through a SECOND, independent cil_db compile pass.
 *
 *   - METAMORPHIC ORACLE (determinism): compiling identical input text into
 *     two freshly-initialised databases with identical options must yield the
 *     same compile result. A correct compiler is deterministic; if one pass
 *     succeeds and the other fails on byte-identical input, that signals a
 *     state/ownership inconsistency (exactly the class of aliased/dangling
 *     ownership bug the H4 root cause is about) that no sanitizer flags.
 */

static void init_db(struct cil_db **db)
{
	cil_db_init(db);
	cil_set_disable_dontaudit(*db, 0);
	cil_set_multiple_decls(*db, 0);
	cil_set_disable_neverallow(*db, 0);
	cil_set_preserve_tunables(*db, 0);
	cil_set_mls(*db, -1);
	cil_set_target_platform(*db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(*db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(*db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0)
		return 0;

	/* ---- Pass 1: identical to reference byte-to-API mapping. ---- */
	struct cil_db *db1 = NULL;
	int rc1 = SEPOL_ERR;
	init_db(&db1);

	if (cil_add_file(db1, "fuzz", data, size) == SEPOL_OK) {
		/* This call walks the AST (cil_pre_verify over the map-class
		 * perms hashtable) and is where the H4 dangling-classperms
		 * condition is dereferenced. */
		rc1 = cil_compile(db1);
	}

	/* NEW ROUTE: on a successful compile, drive the same parsed state
	 * through cil_write_policy_conf, a cil_tree_walk path distinct from
	 * the binary-build route the accepted harnesses take. */
	if (rc1 == SEPOL_OK) {
		FILE *dn = fopen("/dev/null", "w");
		if (dn != NULL) {
			cil_write_policy_conf(dn, db1);
			fclose(dn);
		}
	}

	/* ---- Pass 2: byte-identical re-entrant compile into a fresh db. ---- */
	struct cil_db *db2 = NULL;
	int rc2 = SEPOL_ERR;
	init_db(&db2);

	if (cil_add_file(db2, "fuzz", data, size) == SEPOL_OK) {
		rc2 = cil_compile(db2);
	} else {
		/* add_file failed on second attempt but not first: treat as
		 * non-comparable (do not assert on allocator-ish differences). */
		rc2 = rc1;
	}

	/* ---- Metamorphic determinism oracle. ----
	 * Same option set, same input bytes, independent databases: the
	 * success/failure outcome must agree. Divergence indicates the
	 * compile pipeline left or consumed shared/aliased state (the
	 * ownership-inconsistency family of the H4 root cause). */
	int ok1 = (rc1 == SEPOL_OK);
	int ok2 = (rc2 == SEPOL_OK);
	if (ok1 != ok2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical input gave "
			"rc1=%d rc2=%d\n", rc1, rc2);
		abort();
	}

	cil_db_destroy(&db1);
	cil_db_destroy(&db2);
	return 0;
}