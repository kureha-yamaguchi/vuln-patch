#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-bug harness for the __cil_verify_classperms heap-use-after-free.
 *
 * Root cause: the pre-verify tree walk (cil_pre_verify -> __cil_pre_verify_helper
 * -> __cil_verify_map_class -> cil_symtab_map -> __verify_map_perm_classperms ->
 * __cil_verify_classperms) walks classperms that may already have been destroyed
 * when a classmapping / classpermission referenced dangling data. The assumption
 * those frames make is that every classperms list reachable from a map class or
 * classpermission still points at live data after AST build/resolve.
 *
 * Instead of re-running the original single compile (which re-finds the known
 * UAF immediately on the PoC), this harness:
 *
 *   1) EXPLORE FIRST: compiles a FIRST db to completion (build/resolve/post),
 *      reaching cil_fqn_qualify, cil_symtab_map via cil_fqn and the post-verify
 *      paths, plus cil_binary_create_allocated_pdb / cil_build_policydb — call
 *      sequences and entry points the plain harness only hits on success.
 *
 *   2) THEN re-parses the SAME bytes into a SECOND, independent db and compiles
 *      it, exercising re-entrant use of the whole region.
 *
 *   3) ORACLE: cil_compile() is documented to leave the db in a consistent
 *      state regardless of outcome: after a successful compile, cil_build_policydb
 *      must succeed too, and after a failed compile the db must not be usable to
 *      produce a policydb. We check a weaker, always-true relation: compiling the
 *      exact same source bytes twice (into two fresh db objects) must yield the
 *      SAME success/failure verdict. A divergence means compilation depends on
 *      freed/uninitialised state carried across the region — exactly the class of
 *      bug the UAF belongs to, and one no sanitizer reports when it doesn't
 *      happen to dereference freed memory.
 */

static int compile_once(const uint8_t *data, size_t size, int build_pdb)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int target = SEPOL_TARGET_SELINUX;
	int verdict = 0; /* 0 = compile failed, 1 = compile ok */

	cil_db_init(&db);
	if (db == NULL)
		return -1;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1; /* parse rejected -> not a meaningful verdict */
	}

	/* This drives the full region: cil_build_ast, cil_resolve_ast,
	 * cil_fqn_qualify, cil_post_process -> cil_pre_verify -> the crash frames. */
	if (cil_compile(db) == SEPOL_OK) {
		verdict = 1;
		if (build_pdb) {
			/* Reach cil_binary_create_allocated_pdb / cil_build_policydb. */
			if (cil_build_policydb(db, &pdb) == SEPOL_OK && pdb != NULL) {
				sepol_policydb_optimize(pdb);
			}
		}
	}

	if (pdb != NULL)
		sepol_policydb_free(pdb);
	cil_db_destroy(&db);
	return verdict;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* First compile: full path including policydb build on success. */
	int v1 = compile_once(data, size, 1);

	/* Second compile of the SAME bytes into a fresh db: re-entrant exercise
	 * of the whole region and the basis for the determinism oracle. */
	int v2 = compile_once(data, size, 0);

	/* [oracle:cil_compile_determinism]
	 * Two independent compiles of identical source bytes must agree on whether
	 * compilation succeeds. If one succeeds and the other fails (both reached a
	 * real verdict, not a parse rejection), compilation is consuming state that
	 * does not belong to a fresh db -- the same defect family as the UAF. */
	if (v1 >= 0 && v2 >= 0 && v1 != v2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] same source produced "
			"different compile verdicts: first=%d second=%d\n",
			v1, v2);
		abort();
	}

	return 0;
}