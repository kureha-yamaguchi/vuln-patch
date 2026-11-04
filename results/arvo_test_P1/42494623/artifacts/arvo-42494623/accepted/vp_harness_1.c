#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Root-cause probe for the heap-use-after-free in cil_reset_classpermission,
 * reached via:
 *   cil_compile -> cil_resolve_ast -> cil_reset_ast -> cil_tree_walk(...)
 *     -> __cil_reset_node -> cil_reset_classmapping / cil_reset_classpermission
 *
 * The underlying assumption violated by the PoC: when an optional block is
 * disabled during resolution, the declarations inside it (classpermission,
 * classmapping, classperms sets) are destroyed by cil_resolve_ast, yet the
 * AST reset walk still traverses those nodes and dereferences the freed
 * classpermission (cp->classperms). Any input that causes an optional to be
 * disabled while something still references a classpermission/classmapping
 * inside (or pointing into) it is a sibling of this bug.
 *
 * This first harness takes the most direct route: feed the fuzzed bytes
 * verbatim into a single CIL file (same mapping as the reference harness)
 * and run the full cil_compile, which is what drives the reset-after-disable
 * path. We additionally run a re-entrant second compile on a freshly built
 * db using the same input so the fuzzer can explore repeated-reset routes.
 */

static void run_compile(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	/* Match the reference harness configuration. */
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same bytes-to-API mapping as the reference harness: the raw buffer
	 * is handed to cil_add_file unmodified (no length prefix, no re-encoding),
	 * which keeps the recorded PoC a valid seed. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto out;

	/* cil_compile internally performs build -> resolve -> reset; the
	 * disabled-optional reset walk inside cil_resolve_ast is exactly the
	 * region of the crash. We do not need to reach policydb emission. */
	(void)cil_compile(db);

out:
	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	enum cil_log_level log_level = CIL_ERR;

	cil_set_log_level(log_level);

	if (size == 0)
		return 0;

	/* Direct route: drive the fuzzed input through the full compile,
	 * which triggers cil_reset_ast when an optional is disabled. */
	run_compile(data, size);

	/* Re-entrant route: a second independent compile of the same input on
	 * a fresh db. This exercises the reset/resolve machinery again and lets
	 * mutations that depend on allocation/reuse ordering surface sibling
	 * use-after-free conditions without replaying a constant. */
	if (size > 1)
		run_compile(data, size);

	/* Split route: if the input is large enough, also compile only the
	 * leading half as a standalone policy fragment. Many disabled-optional
	 * UAFs depend on a partial/truncated declaration set still referencing
	 * freed classpermission nodes; this opens that variation to the fuzzer. */
	if (size >= 4) {
		size_t half = size / 2;
		run_compile(data, half);
	}

	return 0;
}