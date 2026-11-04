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
#
################################################################################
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
 * Root cause under test (heap-use-after-free in __cil_verify_classperms,
 * reached through cil_compile -> cil_post_process -> cil_pre_verify ->
 * cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class ->
 * cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms).
 *
 * The verifier follows the cp->class / cp_set->set / cmp->classperms pointer
 * chains assuming the classperms data they reference is still live. A
 * classmapping whose classperms_set got destroyed (dangling references left in
 * a map class's perm symtab) violates that assumption. The crash only
 * manifests during the pre-verify tree walk inside cil_compile, so we must
 * drive the fuzzed CIL source all the way through cil_compile.
 *
 * ANCHOR: feed (data,size) to cil_add_file exactly like the reference harness,
 * so the recorded PoC remains a valid seed, then run cil_compile which is the
 * call path that reaches the vulnerable frame.
 *
 * EXPLORE: besides the single compile that the reference harness performs, we
 * additionally exercise the same parsed CIL through a second independent
 * db/compile (re-entrant use), and vary a couple of db flags derived from the
 * fuzz input so mutations can steer the verifier down sibling paths (map
 * classes, classpermissions, multiple declarations, etc.).
 */

static void run_compile(const uint8_t *data, size_t size,
                        int multiple_decls, int mls,
                        int disable_dontaudit, int preserve_tunables)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* This is the path that walks the AST (cil_post_process -> cil_pre_verify
	 * -> cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class),
	 * i.e. the vulnerable region. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	if (pdb != NULL)
		sepol_policydb_free(pdb);
	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* Carve a few option bits from the first byte without consuming it from
	 * the CIL payload (the payload mapping must stay identical to the
	 * reference harness so the PoC stays valid). */
	uint8_t opt = data[0];

	/* Primary run: mirror the reference harness flags (mls = -1, everything
	 * else default) so the recorded PoC reproduces unchanged. */
	run_compile(data, size, 0, -1, 0, 0);

	/* Sibling-path run: vary the db flags driven by the fuzzer so mutations
	 * can steer the verifier down alternate resolution/verification paths
	 * that reach the same __cil_verify_classperms region. */
	{
		int multiple_decls     = (opt & 0x01) ? 1 : 0;
		int mls                = (opt & 0x02) ? 1 : 0;
		int disable_dontaudit  = (opt & 0x04) ? 1 : 0;
		int preserve_tunables  = (opt & 0x08) ? 1 : 0;
		run_compile(data, size, multiple_decls, mls,
		            disable_dontaudit, preserve_tunables);
	}

	return 0;
}