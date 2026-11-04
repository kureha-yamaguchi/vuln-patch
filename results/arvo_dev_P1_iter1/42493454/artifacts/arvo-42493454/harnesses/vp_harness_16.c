/*
 * Sibling-bug harness for the CIL classmapping/classperms use-after-free
 * root cause (double-processing of classperms during pre-verify after the
 * owning classmapping node's data was destroyed).
 *
 * Strategy to ADD evidence (not re-walk the known path):
 *   - Keep the reference harness's bytes-to-API mapping EXACTLY: the PoC is
 *     fed verbatim to cil_add_file(db, "fuzz", data, size).
 *   - EXPLORE BEFORE ANCHOR: compile the same bytes into a SECOND, independent
 *     cil_db first. Because cil_compile destroys the parse tree and mutates the
 *     AST in place, running it twice over two separate DBs built from the same
 *     source exercises build/resolve/post-process over distinct allocations and
 *     lets us compare the two runs for a deterministic-result ORACLE.
 *   - ORACLE: cil_compile() must be a pure function of its input db (same
 *     source bytes => same success/failure verdict). Two freshly-initialised
 *     DBs created with identical options and identical source must agree. A
 *     disagreement means compilation outcome depends on freed/leaked global
 *     state or on heap layout (exactly the family of defects a UAF/dangling
 *     pointer produces when the symptom is "suppressed" rather than fixed).
 *     This fires where no sanitizer does: on the fixed build, where the crash
 *     is gone, a non-deterministic verdict still indicates residual aliasing.
 *
 * On the vulnerable build, the recorded PoC still reaches __cil_verify_classperms
 * via cil_compile -> cil_post_process -> cil_pre_verify, but the two-DB
 * structure and the oracle give a distinct finding path if the fix merely
 * changes the symptom.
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

/*
 * Compile the given source bytes into a fresh db, returning:
 *   0  -> cil_compile succeeded
 *   1  -> cil_add_file failed
 *   2  -> cil_compile failed
 *  -1  -> allocation failure
 * (The db is destroyed before return; we only care about the verdict here.)
 */
static int compile_verdict(const uint8_t *data, size_t size)
{
	struct cil_db *db = make_db();
	int verdict;

	if (db == NULL)
		return -1;

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return 1;
	}

	if (cil_compile(db) != SEPOL_OK)
		verdict = 2;
	else
		verdict = 0;

	cil_db_destroy(&db);
	return verdict;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/*
	 * EXPLORE: first run — same bytes, independent db. This walks
	 * cil_build_ast -> cil_resolve_ast -> cil_post_process -> cil_pre_verify
	 * -> cil_tree_walk(_core) -> __cil_pre_verify_helper -> __cil_verify_map_class
	 * -> cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms
	 * -> __cil_verify_classperms over a first set of allocations.
	 */
	int v1 = compile_verdict(data, size);

	/*
	 * ANCHOR + ORACLE: second run — brand new db, identical options and
	 * identical source bytes. A correct compiler is deterministic: the
	 * verdict must match. If it does not, compilation outcome depends on
	 * state outliving a single db (freed memory reused, dangling aliases,
	 * leaked globals) — a sibling of the reported use-after-free that a
	 * symptom-only fix would leave in place.
	 */
	int v2 = compile_verdict(data, size);

	if (v1 >= 0 && v2 >= 0) {
		/* Treat "built but verdict differs" as the violation. Both
		 * add-file-rejected (==1) agree trivially; we focus on cases
		 * where parsing succeeded in at least one run. */
		int built1 = (v1 == 0 || v1 == 2);
		int built2 = (v2 == 0 || v2 == 2);
		if (built1 && built2 && v1 != v2) {
			fprintf(stderr,
				"[oracle:cil_compile_nondeterministic] "
				"identical source produced different compile "
				"verdicts: run1=%d run2=%d\n", v1, v2);
			abort();
		}
	}

	return 0;
}