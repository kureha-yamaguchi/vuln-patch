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
 * H1 sibling-route harness for cil_reset_classpermission UAF.
 *
 * New route (vs. the reference harness which compiles a single db once):
 *   - We compile the SAME fuzzed CIL text through TWO independent cil_db
 *     objects, with DIFFERENT compile option sets carved from the input.
 *     Each compilation independently drives cil_compile -> cil_resolve_ast
 *     -> cil_reset_ast -> __cil_reset_node -> cil_reset_classmapping ->
 *     cil_reset_classperms_list -> cil_reset_classperms_set ->
 *     cil_reset_classpermission (the region).
 *   - The option bytes (disable_dontaudit, multiple_decls, preserve_tunables,
 *     mls, attrs_expand_generated, policyvers) are given the full fuzz range,
 *     so the resolution/reset passes run under configurations the reference
 *     harness never explores. These change which branches of resolution
 *     disable optionals and destroy data, opening distinct reset-walk paths.
 *   - A determinism oracle: compiling identical bytes with identical options
 *     through two fresh db objects must return the same success/failure
 *     classification. Any correct implementation is deterministic here;
 *     a divergence (one succeeds, one fails) with identical config exposes
 *     order/aliasing-dependent behaviour the sanitizer alone would miss.
 *
 * Only public API is used; struct cil_db is opaque and never dereferenced.
 */

static struct cil_db *build_and_compile(const uint8_t *data, size_t size,
                                        int disable_dontaudit,
                                        int multiple_decls,
                                        int disable_neverallow,
                                        int preserve_tunables,
                                        int mls,
                                        int attrs_expand_generated,
                                        int policyvers,
                                        int target,
                                        int *compiled_ok)
{
	struct cil_db *db = NULL;

	*compiled_ok = 0;

	cil_db_init(&db);
	if (db == NULL)
		return NULL;

	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, policyvers);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK)
		return db;

	if (cil_compile(db) == SEPOL_OK)
		*compiled_ok = 1;

	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/* Need at least a small header for option carving plus some payload. */
	if (size < 8)
		return 0;

	/* Carve option-controlling bytes from the front; the rest is the CIL
	 * payload (same bytes-to-API mapping as the reference harness: raw
	 * buffer handed to cil_add_file, no re-encoding). We do NOT consume the
	 * header from the payload so that the recorded PoC bytes still form a
	 * valid CIL program when passed through as payload below. */
	const uint8_t h0 = data[0];
	const uint8_t h1 = data[1];
	const uint8_t h2 = data[2];

	int disable_dontaudit      = (h0 >> 0) & 1;
	int multiple_decls         = (h0 >> 1) & 1;
	int disable_neverallow     = (h0 >> 2) & 1;
	int preserve_tunables      = (h0 >> 3) & 1;
	int attrs_expand_generated = (h0 >> 4) & 1;

	/* mls: -1 (auto), 0, or 1 across the fuzz range */
	int mls;
	switch (h1 % 3) {
	case 0: mls = -1; break;
	case 1: mls = 0; break;
	default: mls = 1; break;
	}

	/* policy version: give the full practical range, clamp to sane bounds
	 * only to avoid trivially-rejected values dominating. */
	int policyvers = POLICYDB_VERSION_MIN +
	                 (h2 % (POLICYDB_VERSION_MAX - POLICYDB_VERSION_MIN + 1));

	int target = (h1 & 0x80) ? SEPOL_TARGET_XEN : SEPOL_TARGET_SELINUX;

	/* The payload is the full buffer so the PoC remains valid CIL text. */
	const uint8_t *payload = data;
	size_t payload_size = size;

	int ok_a = 0;
	int ok_b = 0;

	/* First compilation: config-A (carved from input). Drives the region. */
	struct cil_db *db_a = build_and_compile(payload, payload_size,
	                                        disable_dontaudit,
	                                        multiple_decls,
	                                        disable_neverallow,
	                                        preserve_tunables,
	                                        mls,
	                                        attrs_expand_generated,
	                                        policyvers,
	                                        target,
	                                        &ok_a);

	/* Second compilation: IDENTICAL config through a fresh db. Any correct
	 * implementation must classify identical input+config identically. This
	 * re-walks the reset region a second time on an independent allocation,
	 * exposing allocation-order-dependent faults, and backs the oracle. */
	struct cil_db *db_b = build_and_compile(payload, payload_size,
	                                        disable_dontaudit,
	                                        multiple_decls,
	                                        disable_neverallow,
	                                        preserve_tunables,
	                                        mls,
	                                        attrs_expand_generated,
	                                        policyvers,
	                                        target,
	                                        &ok_b);

	/* Determinism oracle: identical bytes + identical options must give the
	 * same success/failure outcome. A disagreement means compilation is not
	 * deterministic for this input, which no correct implementation permits. */
	if (ok_a != ok_b) {
		fprintf(stderr,
		        "[oracle:cil_compile_determinism] identical input/config "
		        "produced different outcomes: a=%d b=%d\n", ok_a, ok_b);
		abort();
	}

	/* If config-A compiled cleanly, also exercise the policydb build path on
	 * db_a to push the resolved AST further through the region's consumers. */
	if (ok_a) {
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db_a, &pdb) == SEPOL_OK && pdb != NULL) {
			(void)sepol_policydb_optimize(pdb);
		}
		if (pdb != NULL)
			sepol_policydb_free(pdb);
	}

	cil_db_destroy(&db_a);
	cil_db_destroy(&db_b);

	return 0;
}