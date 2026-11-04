/*
# Copyright 2020 Google Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
*/

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Root cause of the original crash:
 *   cil_compile() verifies the AST (cil_pre_verify -> __cil_verify_map_class ->
 *   __cil_verify_classperms) while that same AST still references classperms
 *   structures that were destroyed earlier in processing.  The verifier walks
 *   through a dangling struct cil_perm->classperms pointer => heap-use-after-free.
 *
 * The already-walked path drives the PoC straight through a single cil_compile()
 * call: the fuzzer replays the PoC first and re-finds the recorded UAF before
 * anything else runs.
 *
 * This harness explores the SAME root cause along a DIFFERENT sequence:
 *
 *   (1) First build a *separate* cil_db from the same bytes and run it all the
 *       way through cil_compile() + cil_build_policydb().  This exercises the
 *       verify/post-process/build region (cil_post_process, cil_fqn_qualify,
 *       cil_binary_create_allocated_pdb, __evaluate_map_class, cil_expand_class,
 *       hashtab_map via the post stage) on a successfully-compiled database --
 *       a path the existing anchored harness never reaches because it dies in
 *       the verifier first.
 *
 *   (2) Then compile a second, fresh database from the same bytes -- a
 *       re-entrant / repeated-use path.  If the first full pass mutated any
 *       process-global state (symbol tables, log state) in a way that a correct
 *       implementation must not, the second independent compile diverges.
 *
 *   (3) ORACLE: a correct, deterministic compiler returns the same verdict for
 *       the same input every time, independent of earlier databases.  Two
 *       freshly-initialised cil_db objects fed byte-identical input MUST agree
 *       on whether cil_compile() succeeds.  If they disagree, that is a bug no
 *       sanitizer reports (stale/global/freed state leaking across compiles),
 *       and it is exactly the kind of latent damage a fix that merely suppressed
 *       the UAF symptom would leave behind.
 */

static int compile_once(const uint8_t *data, size_t size, int build_pdb)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int rc_compile = -1;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -2; /* parse/add rejected -- distinct from compile outcome */
	}

	rc_compile = cil_compile(db);

	if (build_pdb && rc_compile == SEPOL_OK) {
		if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
			/* Exercise the post-build region on a good database. */
			(void)sepol_policydb_optimize(pdb);
		}
	}

	if (pdb != NULL)
		sepol_policydb_free(pdb);
	cil_db_destroy(&db);

	return rc_compile; /* SEPOL_OK or an error code */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/*
	 * Make a private copy so the two independent compiles below cannot
	 * alias or share the caller's buffer in any surprising way.
	 */
	uint8_t *buf = (uint8_t *)malloc(size);
	if (!buf)
		return 0;
	memcpy(buf, data, size);

	/* Pass 1: drive the full compile + build + post-process region. */
	int r1 = compile_once(buf, size, 1);

	/* Pass 2: fresh, re-entrant compile of the identical bytes. */
	int r2 = compile_once(buf, size, 0);

	/*
	 * ORACLE: determinism / independence across fresh databases.
	 * Only compare when both passes actually got past cil_add_file
	 * (r == -2 means the input was rejected at parse time; we do not
	 * want to flag library-rejected inputs as false positives).
	 */
	if (r1 != -2 && r2 != -2) {
		int ok1 = (r1 == SEPOL_OK);
		int ok2 = (r2 == SEPOL_OK);
		if (ok1 != ok2) {
			fprintf(stderr,
				"[oracle:cil_compile_determinism] "
				"two fresh cil_db compiles of identical input "
				"disagreed: pass1=%d pass2=%d\n", r1, r2);
			free(buf);
			abort();
		}
	}

	free(buf);
	return 0;
}