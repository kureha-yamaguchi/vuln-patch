#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4: cil_resolve_classperms route.
 *
 * Anchor: feed (data, size) to cil_add_file + cil_compile exactly like the
 * reference harness, so the recorded PoC still drives the known
 * __cil_verify_classperms path.
 *
 * Explore: build a small CIL prelude in-harness that sets up a map->map
 * classmapping chain across an optional (the H4 variant) and splice the fuzz
 * bytes AFTER it, so the fuzzer starts inside the right dialect. Then drive
 * the SAME bytes through a second, independent compile of the same input
 * (re-entrant use), which re-runs resolve/reset/verify and exercises the
 * region a second time on a freshly parsed DB.
 */

static int run_compile(const uint8_t *buf, size_t len, sepol_policydb_t **out_pdb)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int ok = 0;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
		goto out;

	if (cil_compile(db) != SEPOL_OK)
		goto out;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto out;

	ok = 1;
out:
	if (out_pdb && ok) {
		*out_pdb = pdb;
		pdb = NULL;
	}
	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
	return ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/* ---- 1) Anchor: PoC bytes straight through, exactly like reference ---- */
	{
		sepol_policydb_t *pdb = NULL;
		if (run_compile(data, size, &pdb)) {
			sepol_policydb_free(pdb);
		}
	}

	/* ---- 2) Explore: prepend an H4 map->map-chain-across-optional scaffold
	 * and splice the fuzz bytes after it so mutations land inside the right
	 * dialect, then compile again (second route into resolve/reset/verify). */
	{
		static const char prelude[] =
			"(class file (read write))\n"
			"(classmap CM1 (p1))\n"
			"(classmap CM2 (p2))\n"
			"(classmapping CM2 p2 (CM1 (p1)))\n"
			"(optional o1\n"
			"  (classmapping CM1 p1 (undef_class (read)))\n"
			"  (type undeclared_ref_t)\n"
			")\n";
		size_t plen = sizeof(prelude) - 1;
		size_t total = plen + size;
		uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
		if (buf) {
			memcpy(buf, prelude, plen);
			if (size)
				memcpy(buf + plen, data, size);

			sepol_policydb_t *pdb = NULL;
			if (run_compile(buf, total, &pdb)) {
				sepol_policydb_free(pdb);
			}
			free(buf);
		}
	}

	return 0;
}