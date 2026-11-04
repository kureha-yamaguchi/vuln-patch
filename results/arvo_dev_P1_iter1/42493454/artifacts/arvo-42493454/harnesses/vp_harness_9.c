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
 * Sibling-bug probe for the classmapping/classperms heap-use-after-free
 * reached via cil_compile -> cil_post_process -> cil_pre_verify ->
 * __cil_verify_map_class -> __verify_map_perm_classperms ->
 * __cil_verify_classperms.
 *
 * Instead of driving the recorded PoC straight through a single cil_compile
 * (which re-finds the known UAF), this harness:
 *   (1) builds an independent cil_db and compiles the SAME bytes,
 *   (2) builds a SECOND independent cil_db and compiles the SAME bytes again,
 *   (3) applies a metamorphic determinism oracle: compiling identical input
 *       through two freshly-initialised databases with identical settings must
 *       yield identical success/failure results.  A divergence means state
 *       leaked across the supposedly-independent compile (e.g. a dangling
 *       classperms pointer whose liveness depends on allocator reuse), which
 *       no sanitizer reports directly when neither run happens to touch freed
 *       memory on this particular layout.
 *
 * The second DB also exercises the post-process verification path again,
 * giving the fuzzer a distinct stack into the touched region per iteration.
 */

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

/* Compile the given bytes on a fresh db; return the cil_compile rc, and
 * optionally continue into binary build to widen coverage of the region. */
static int run_once(const uint8_t *data, size_t size, int build_binary)
{
	struct cil_db *db = make_db();
	sepol_policydb_t *pdb = NULL;
	int rc_compile = SEPOL_ERR;

	if (db == NULL)
		return SEPOL_ERR;

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return SEPOL_ERR;
	}

	/* Anchored path: cil_compile internally runs build_ast, resolve_ast,
	 * fqn_qualify and cil_post_process (-> cil_pre_verify -> map-class
	 * verification), which is exactly the touched region. */
	rc_compile = cil_compile(db);

	if (rc_compile == SEPOL_OK && build_binary) {
		if (cil_build_policydb(db, &pdb) == SEPOL_OK && pdb != NULL) {
			/* Exercise optimize/write paths too. */
			sepol_policydb_optimize(pdb);
		}
	}

	if (pdb != NULL)
		sepol_policydb_free(pdb);
	cil_db_destroy(&db);
	return rc_compile;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0 || size > (1u << 20))
		return 0;

	cil_set_log_level(CIL_ERR);

	/* Make an owned, NUL-terminated copy so both runs see byte-identical
	 * input even if the library were to peek past the buffer. The CIL API
	 * takes (buf, len), so we pass the length explicitly; the terminator is
	 * defensive only. */
	uint8_t *buf = (uint8_t *)malloc(size + 1);
	if (buf == NULL)
		return 0;
	memcpy(buf, data, size);
	buf[size] = '\0';

	/* First independent compile of the parsed state (anchored region). */
	int rc_a = run_once(buf, size, 1);

	/* Second independent compile of the IDENTICAL bytes through a brand-new
	 * database.  This is a different call sequence into the same region and
	 * gives the fuzzer a second, separately-allocated AST to verify. */
	int rc_b = run_once(buf, size, 0);

	/* Metamorphic / determinism oracle:
	 * Two freshly-initialised databases, identical settings, identical
	 * input bytes, no shared state -> cil_compile must agree on
	 * success-vs-failure.  If it does not, compilation depends on residual
	 * process state (a dangling/reused classperms allocation being the
	 * prime suspect in this region), which is a correctness bug no
	 * sanitizer flags unless the freed memory is actually dereferenced on
	 * this run's heap layout. */
	int ok_a = (rc_a == SEPOL_OK);
	int ok_b = (rc_b == SEPOL_OK);
	if (ok_a != ok_b) {
		fprintf(stderr,
			"[oracle:cil_compile_nondeterministic] "
			"same input, independent DBs disagree: rc_a=%d rc_b=%d\n",
			rc_a, rc_b);
		abort();
	}

	free(buf);
	return 0;
}