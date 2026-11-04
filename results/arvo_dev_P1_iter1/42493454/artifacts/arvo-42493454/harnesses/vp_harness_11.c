/*
 * Sibling-bug harness for the CIL classmapping / classperms use-after-free.
 *
 * ROOT CAUSE (from the crash report): __cil_verify_classperms walks a
 * cil_classperms list whose backing storage (cil_classperms_set, allocated
 * in cil_destroy_classperms_set) was already freed as part of destroying a
 * classmapping node. The verify pass reads a dangling pointer. The real
 * invariant being violated is a LIFECYCLE one: once the compile pipeline
 * destroys/transforms AST data (classmapping -> classperms list), any later
 * traversal of the same db must not re-visit the freed structures.
 *
 * Instead of re-walking the exact original path (cil_compile -> cil_post_process
 * -> cil_pre_verify -> __cil_verify_map_class), this harness drives the SAME
 * input shape through a DIFFERENT call sequence and adds metamorphic lifecycle
 * oracles that no sanitizer performs:
 *
 *   [oracle:determinism]  compiling the identical bytes twice into two
 *                         independent cil_db objects must agree on success/
 *                         failure. A compile that is non-deterministic on
 *                         identical input (e.g. because the first run's
 *                         transform left shared/dangling state) is a bug
 *                         even if neither run crashes.
 *
 *   [oracle:idempotent-build] after a successful compile, building the
 *                         policydb twice from the same db must agree. If the
 *                         first build mutated/freed AST data that the second
 *                         build then reads, results diverge (or crash) — the
 *                         same lifecycle fault class as the reported UAF, but
 *                         surfaced along a different entry path.
 *
 * The recorded PoC is passed through cil_add_file exactly as the reference
 * harness does (raw bytes, no re-encoding), so it remains a valid seed.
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	/* Need at least a trivially non-empty policy to parse. */
	if (size == 0 || size > (1u << 22))
		return 0;

	cil_set_log_level(CIL_ERR);

	/* ---- First independent pipeline ------------------------------------ */
	struct cil_db *db1 = make_db();
	if (db1 == NULL)
		return 0;

	int add1 = cil_add_file(db1, "fuzz", data, size);
	int compile1 = SEPOL_ERR;
	if (add1 == SEPOL_OK) {
		/* Anchor path: this is the compile that, on the vulnerable
		 * build, drives cil_post_process -> cil_pre_verify ->
		 * __cil_verify_map_class -> __cil_verify_classperms. */
		compile1 = cil_compile(db1);
	}

	/* If the first compile succeeded, exercise a DIFFERENT downstream
	 * entry path (binary build) twice on the same db. cil_build_policydb
	 * walks the resolved AST via cil_tree_walk / cil_binary_create_allocated_pdb,
	 * a sibling consumer of the very structures the verify pass touched. */
	sepol_policydb_t *pdb_a = NULL;
	sepol_policydb_t *pdb_b = NULL;
	int build_a = SEPOL_ERR;
	int build_b = SEPOL_ERR;
	if (compile1 == SEPOL_OK) {
		build_a = cil_build_policydb(db1, &pdb_a);
		build_b = cil_build_policydb(db1, &pdb_b);

		/* [oracle:idempotent-build] Building the policydb from the same
		 * fully-compiled db must yield the same success/failure both
		 * times. Divergence means the first build consumed or freed AST
		 * state the second build relied on — the same lifecycle defect
		 * family as the reported classperms use-after-free, reached via
		 * a different call sequence and caught where ASan would not fire
		 * if the fix merely papered over the verify-time symptom. */
		if ((build_a == SEPOL_OK) != (build_b == SEPOL_OK)) {
			fprintf(stderr,
				"[oracle:idempotent-build] repeated cil_build_policydb "
				"disagreed: first=%d second=%d\n",
				build_a, build_b);
			abort();
		}
	}

	/* ---- Second fully independent pipeline over identical bytes -------- */
	struct cil_db *db2 = make_db();
	int add2 = SEPOL_ERR;
	int compile2 = SEPOL_ERR;
	if (db2 != NULL) {
		add2 = cil_add_file(db2, "fuzz", data, size);
		if (add2 == SEPOL_OK)
			compile2 = cil_compile(db2);
	}

	/* [oracle:determinism] Two independent compilations of byte-identical
	 * input must agree on whether the policy compiles. Any disagreement
	 * (same bytes -> SEPOL_OK once and SEPOL_ERR once) points at order/
	 * lifecycle-dependent state in the compile pipeline — exactly the kind
	 * of defect where a freed/shared classmapping structure makes outcome
	 * depend on prior runs. Only assert when both add_file succeeded, so we
	 * never flag inputs the parser legitimately rejected. */
	if (add1 == SEPOL_OK && add2 == SEPOL_OK) {
		if ((compile1 == SEPOL_OK) != (compile2 == SEPOL_OK)) {
			fprintf(stderr,
				"[oracle:determinism] cil_compile non-deterministic on "
				"identical input: run1=%d run2=%d\n",
				compile1, compile2);
			abort();
		}
	}

	/* Teardown. cil_db_destroy walks cil_tree_children_destroy ->
	 * cil_destroy_data -> cil_destroy_classmapping, the very free site named
	 * in the crash allocation stack. Destroying both dbs here exercises that
	 * path on inputs mutated away from the PoC. */
	if (pdb_a != NULL)
		sepol_policydb_free(pdb_a);
	if (pdb_b != NULL)
		sepol_policydb_free(pdb_b);
	cil_db_destroy(&db1);
	cil_db_destroy(&db2);

	return 0;
}