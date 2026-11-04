/*
 * Sibling-bug harness for the CIL classmapping / classperms use-after-free.
 *
 * Root cause: during cil_compile(), after cil_build_ast() the classmapping /
 * classpermission AST nodes and their classperms lists can be destroyed
 * (cil_destroy_classmapping -> cil_destroy_classperms_list ->
 * cil_destroy_classperms_set) while a map class's perm symtab still holds
 * cil_perm->classperms pointers into the freed storage.  The later walk in
 * cil_pre_verify()/__cil_verify_map_class()/__verify_map_perm_classperms()
 * then dereferences those dangling pointers in __cil_verify_classperms().
 *
 * The already-found path drives this through a single cil_compile() on the PoC.
 * This harness differs in two ways to add evidence:
 *
 *   1) It runs the SAME parsed input through TWO independent cil_db instances
 *      built from the same bytes, in sequence, and with a second compile that
 *      re-parses — exercising the build/destroy interleaving along a different
 *      API call ordering (fresh db, re-add, re-compile) so the stack to the
 *      fault, if the dangling-pointer condition reproduces, differs from the
 *      reference single-shot path.
 *
 *   2) It adds a tagged metamorphic oracle [oracle:cil_compile_determinism]:
 *      cil_compile() on identical bytes must yield identical success/failure.
 *      A correct implementation is deterministic for a fixed, cleanly
 *      initialised db.  If compiling the same input twice (two fresh dbs,
 *      identical settings) disagrees on SEPOL_OK vs error, that signals the
 *      verify/destroy region left observable state behind or read freed memory
 *      without crashing under the current allocator — a condition no sanitizer
 *      reports on its own.
 *
 * The bytes-to-API mapping matches the reference harness exactly:
 * cil_add_file(db, "fuzz", data, size).
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static int compile_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	int rc;

	cil_db_init(&db);
	if (db == NULL)
		return -1000;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	rc = cil_add_file(db, "fuzz", data, size);
	if (rc != SEPOL_OK) {
		cil_db_destroy(&db);
		return 1; /* classify as "parse rejected" — deterministic bucket */
	}

	/* This drives cil_build_ast -> cil_resolve_ast -> cil_post_process ->
	 * cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper ->
	 * __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms. */
	rc = cil_compile(db);

	cil_db_destroy(&db);

	return (rc == SEPOL_OK) ? 0 : 2; /* compiled ok vs compile error */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* Copy the input so both runs see byte-identical, independently owned
	 * buffers (never assume data is NUL-terminated or stable across calls). */
	uint8_t *buf1 = (uint8_t *)malloc(size);
	uint8_t *buf2 = (uint8_t *)malloc(size);
	if (!buf1 || !buf2) {
		free(buf1);
		free(buf2);
		return 0;
	}
	memcpy(buf1, data, size);
	memcpy(buf2, data, size);

	int r1 = compile_once(buf1, size);
	int r2 = compile_once(buf2, size);

	/* [oracle:cil_compile_determinism]
	 * Compiling the same bytes with two freshly, identically initialised
	 * cil_db instances must produce the same outcome bucket.  Any divergence
	 * means the verify/build/destroy region (the classperms/classmapping
	 * lifetime handling) depends on freed or stale state — exactly the family
	 * of defect the reported use-after-free belongs to, surfaced without
	 * requiring the allocator to have reused the freed block. */
	if (r1 != r2 && r1 >= 0 && r2 >= 0) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical input compiled "
			"to different outcomes: run1=%d run2=%d size=%zu\n",
			r1, r2, size);
		free(buf1);
		free(buf2);
		abort();
	}

	free(buf1);
	free(buf2);
	return 0;
}