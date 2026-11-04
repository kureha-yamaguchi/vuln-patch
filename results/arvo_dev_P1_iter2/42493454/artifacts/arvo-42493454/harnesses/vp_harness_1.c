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
 * Root-cause probe for the heap-use-after-free in __cil_verify_classperms
 * (reached via cil_compile -> cil_post_process -> cil_pre_verify ->
 *  cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class ->
 *  cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms ->
 *  __cil_verify_classperms).
 *
 * The underlying reason is that a classmapping's classperms list (freed in
 * cil_destroy_classperms_set / cil_destroy_classmapping) is still referenced by
 * a map-class permission's classperms during pre-verification. The direct route
 * into that region is the full compile pipeline, which runs cil_post_process
 * exactly like the reference harness. To diverge and open a wider route, this
 * harness compiles the SAME parsed input TWICE against two independent databases
 * built from the same bytes: this re-exercises build_ast / resolve_ast /
 * post_process (and thus the whole __cil_verify_* walk) through fresh allocation
 * patterns, which can surface sibling dangling-reference states that the single
 * compile path does not. Mutations of the seed PoC vary which classmapping /
 * map-class graph is constructed.
 *
 * We deliberately stop at cil_compile() and do NOT proceed to
 * cil_build_policydb(), keeping the focus on the verification walk region.
 */

static struct cil_db *build_and_compile(const uint8_t *data, size_t size)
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

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}

	/* cil_compile() drives cil_post_process -> cil_pre_verify ->
	 * cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class ->
	 * cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms ->
	 * __cil_verify_classperms, i.e. the exact crash call graph. */
	(void)cil_compile(db);

	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* First, anchor: identical bytes-to-API mapping as the reference
	 * harness, so the recorded PoC remains a valid seed and drives the
	 * verification walk the original crash came from. */
	struct cil_db *db1 = build_and_compile(data, size);
	if (db1 != NULL)
		cil_db_destroy(&db1);

	/* Explore: re-run the same parse/build/resolve/verify pipeline on a
	 * fresh database from the same bytes. This re-enters the touched region
	 * with a different allocation history and can expose sibling dangling
	 * references in the classperms/classmapping verification path. */
	struct cil_db *db2 = build_and_compile(data, size);
	if (db2 != NULL)
		cil_db_destroy(&db2);

	return 0;
}