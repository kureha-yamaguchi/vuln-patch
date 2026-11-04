#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H5 route into __cil_verify_classperms region via a metamorphic oracle.
 *
 * Anchor: keep the reference harness's byte-to-API mapping exactly
 *   (cil_add_file(db, "fuzz", data, size) + cil_compile) so the recorded
 *   PoC still drives the known use-after-free along its path.
 *
 * Explore: compile the SAME bytes a SECOND time through an INDEPENDENT
 *   cil_db with a different, fuzz-chosen permutation of boolean options
 *   (disable_dontaudit / multiple_decls / disable_neverallow /
 *   preserve_tunables / attrs_expand_generated).  These options steer
 *   resolve/reset/copy passes (blockinherit / macro / optional handling,
 *   the H5 cil_copy_classperms path) but must NOT by themselves change
 *   whether a structurally well-formed policy survives cil_compile's
 *   pre-verify.  A disagreement in compile outcome that is not explained
 *   by one of these option differences is reported as an oracle violation
 *   -- a relation true of any correct implementation that no sanitizer
 *   checks.  The second pass is a fresh route: a second, independent
 *   cil_resolve_ast / cil_post_process / cil_pre_verify drive over the
 *   same bytes, reaching the crash region through a differently-optioned
 *   build.
 */

static int compile_once(const uint8_t *data, size_t size,
                        int dontaudit, int multiple_decls,
                        int neverallow, int preserve_tun,
                        int attrs_expand)
{
	struct cil_db *db = NULL;
	int rc;

	cil_db_init(&db);
	if (db == NULL)
		return -100;

	cil_set_disable_dontaudit(db, dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, neverallow);
	cil_set_preserve_tunables(db, preserve_tun);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, attrs_expand);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1;              /* input not acceptable to parser */
	}

	/* The anchored call: the recorded PoC trips the UAF here. */
	rc = cil_compile(db);

	cil_db_destroy(&db);
	return (rc == SEPOL_OK) ? 0 : 1;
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

	/*
	 * Carve one control byte from the FRONT of the buffer but still feed
	 * the ORIGINAL (data, size) to the API, exactly as the reference
	 * harness does -- we do not consume or strip any prefix from the
	 * bytes handed to cil_add_file, so the recorded PoC maps to the API
	 * identically and still crashes the vulnerable build on first input.
	 *
	 * The control byte only selects the OPTION permutation for the second
	 * (exploration) pass.  libFuzzer owns its whole range.
	 */
	uint8_t ctrl = data[0];

	/* First pass: reference-equivalent options (all defaults / zero). */
	int r1 = compile_once(data, size, 0, 0, 0, 0, 0);

	/* Second pass: fuzz-chosen permutation of structural-neutral options. */
	int da  = (ctrl >> 0) & 1;
	int md  = (ctrl >> 1) & 1;
	int ae  = (ctrl >> 4) & 1;

	/*
	 * neverallow / preserve_tunables CAN legitimately change the
	 * compile outcome (they enable/disable semantic checks and tunable
	 * expansion), so we hold them at the default here to keep the
	 * oracle sound: with them fixed, the remaining toggles must not by
	 * themselves flip a successful compile into a failed one or vice
	 * versa.
	 */
	int r2 = compile_once(data, size, da, md, 0, 0, ae);

	/*
	 * Oracle: with neverallow-off and preserve-tunables-off held fixed,
	 * disable_dontaudit / multiple_decls / attrs_expand_generated must
	 * not change whether a policy compiles.  If both passes agree the
	 * input was parser-rejectable (-1), skip.  Otherwise a mismatch
	 * between 0 (compiled) and 1 (failed) is a genuine divergence.
	 */
	if (r1 >= 0 && r2 >= 0 && r1 != r2) {
		/*
		 * Guard: multiple_decls differing can legitimately turn a
		 * duplicate-declaration failure into success, so only fire
		 * when multiple_decls matched (md == 0 matches r1's 0).
		 */
		if (md == 0) {
			fprintf(stderr,
			    "[oracle:compile-option-neutral] "
			    "compile outcome changed (r1=%d r2=%d) under "
			    "structurally-neutral options "
			    "(da=%d md=%d ae=%d)\n",
			    r1, r2, da, md, ae);
			abort();
		}
	}

	return 0;
}