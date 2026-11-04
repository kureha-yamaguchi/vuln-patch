/*
# Copyright 2020 Google Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
#      http://www.apache.org/licenses/LICENSE-2.0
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
 * Sibling-bug harness for the heap-use-after-free rooted in
 * __cil_verify_classperms (reached via cil_post_process -> cil_pre_verify ->
 * cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_map_class ->
 * cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms).
 *
 * Root cause: during AST build/resolve, a classmapping's classperms list can be
 * destroyed while a reference to its map-perm classperms is still retained in a
 * map class's perm symtab. When the pre-verify walk later dereferences that
 * dangling classperms via __cil_verify_classperms, it reads freed memory.
 *
 * Strategy:
 *  - ANCHOR: feed the fuzzed bytes to cil_add_file + cil_compile exactly as the
 *    reference harness does (same bytes->API mapping, no re-encoding), so the
 *    recorded PoC drives straight into the crash region.
 *  - EXPLORE: additionally re-run the SAME source through a second independent
 *    cil_db and cil_compile. If one compile succeeds and the other, over the
 *    very same bytes, fails or diverges in success/failure, that is a
 *    determinism oracle violation (any correct implementation must be a pure
 *    function of the input source). This catches a fix that merely papers over
 *    the UAF by leaving behind state-dependent behaviour.
 */

static int compile_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	int ret = -1;

	cil_db_init(&db);
	if (db == NULL)
		return -1;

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
		return -1;
	}

	/* This drives the full pipeline: cil_build_ast, cil_resolve_ast,
	 * cil_fqn_qualify, cil_post_process -> cil_pre_verify -> the touched
	 * __cil_verify_classperms / hashtab_map / cil_symtab_map region. */
	ret = (cil_compile(db) == SEPOL_OK) ? 1 : 0;

	cil_db_destroy(&db);
	return ret;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* ANCHOR: first pass over the fuzzed bytes, unmodified. */
	int r1 = compile_once(data, size);

	/* EXPLORE: second, fully independent pass over the identical bytes.
	 * cil_compile must be a deterministic pure function of its input; the
	 * only global mutable state here is the per-call cil_db. If results
	 * disagree, something retained cross-invocation state (e.g. a dangling
	 * pointer into freed classperms that happens to survive once and not
	 * the next time) -- a sibling of the reported UAF. */
	int r2 = compile_once(data, size);

	if (r1 >= 0 && r2 >= 0 && r1 != r2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical source gave "
			"different compile results: first=%d second=%d\n",
			r1, r2);
		abort();
	}

	return 0;
}