/*
 * Sibling-bug harness for the heap-use-after-free rooted in
 * __cil_verify_classperms / classmapping teardown.
 *
 * Root cause: during compile, classpermission/classmapping data referenced
 * through map-class perms can be destroyed (cil_destroy_classperms_set ...
 * cil_destroy_classmapping) while __cil_verify_classperms still walks the
 * classperms list that pointed at it.  The reference harness drives
 * cil_compile() once; this harness drives the same parsed state through the
 * compile pipeline AND, separately, through a second independent compile of a
 * mutated copy of the same bytes, and adds an oracle that compiles the SAME
 * input twice to two distinct db objects and asserts they agree on
 * success/failure (determinism — a property any correct implementation has;
 * a dangling-pointer read can make that non-deterministic).
 *
 * We keep the PoC byte-to-API mapping identical to the reference harness:
 * raw (data, size) handed to cil_add_file.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static struct cil_db *build_and_compile(const uint8_t *data, size_t size,
                                        int *compiled_ok)
{
	struct cil_db *db = NULL;

	*compiled_ok = 0;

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

	/* cil_compile walks the AST through cil_post_process -> cil_pre_verify
	 * -> __cil_pre_verify_helper -> __cil_verify_map_class ->
	 * cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms ->
	 * __cil_verify_classperms, which is the crash region. */
	if (cil_compile(db) == SEPOL_OK)
		*compiled_ok = 1;

	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0 || size > (1u << 20))
		return 0;

	cil_set_log_level(CIL_ERR);

	/* --- Pass 1: anchor. Drive the exact PoC bytes through cil_compile,
	 * which is precisely the path that reaches __cil_verify_classperms. */
	int ok1 = 0;
	struct cil_db *db1 = build_and_compile(data, size, &ok1);

	/* --- Pass 2: determinism oracle. Compile a byte-identical copy into a
	 * fresh, independent db. A correct compiler is deterministic on a given
	 * input; if a freed-then-reused allocation influences verification, the
	 * two independent compiles can disagree on success/failure. We guard
	 * against false positives by only comparing the boolean outcome. */
	int ok2 = 0;
	struct cil_db *db2 = build_and_compile(data, size, &ok2);

	if (db1 != NULL && db2 != NULL && ok1 != ok2) {
		fprintf(stderr,
			"[oracle:compile-determinism] identical input produced "
			"differing compile results: %d vs %d\n", ok1, ok2);
		abort();
	}

	if (db1 != NULL)
		cil_db_destroy(&db1);
	if (db2 != NULL)
		cil_db_destroy(&db2);

	/* --- Pass 3: explore around the anchor. Many of the crash-region
	 * paths are only exercised when the map-class verification runs over
	 * a slightly perturbed policy. Prepend a declaration line so the
	 * fuzzer's mutations of the PoC body still parse through the same
	 * walk, pushing different classperms shapes into
	 * __cil_verify_classperms / __cil_verify_classpermission. */
	{
		static const char prefix[] = "(class CMUT (p))\n";
		size_t plen = sizeof(prefix) - 1;
		uint8_t *buf = (uint8_t *)malloc(plen + size);
		if (buf != NULL) {
			memcpy(buf, prefix, plen);
			memcpy(buf + plen, data, size);

			int ok3 = 0;
			struct cil_db *db3 = build_and_compile(buf, plen + size, &ok3);
			if (db3 != NULL)
				cil_db_destroy(&db3);

			free(buf);
		}
	}

	return 0;
}