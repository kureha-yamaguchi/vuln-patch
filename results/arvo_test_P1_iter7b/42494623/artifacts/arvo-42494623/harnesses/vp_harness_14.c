#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H10 route: drive (classpermissionset ...) referencing a classpermission
 * inside a disabled optional through cil_compile -> cil_resolve_ast ->
 * cil_reset_ast -> __cil_reset_node (CIL_CLASSPERMISSIONSET) ->
 * cil_reset_classpermissionset -> cil_reset_classperms_list.
 *
 * New route vs the covered set:
 *   - carve the public cil_set_* option toggles from the fuzz bytes and give
 *     libFuzzer the full range, so the optional-disabling / re-resolution pass
 *     is exercised under option permutations the anchor harness pins to 0;
 *   - compile the SAME parsed input twice through two independent cil_db
 *     objects and assert the compile outcome is deterministic (metamorphic
 *     oracle: any divergence betrays stale cross-pass state surviving reset).
 */

static int compile_once(const uint8_t *data, size_t size,
                        int disable_dontaudit, int multiple_decls,
                        int disable_neverallow, int preserve_tunables,
                        int mls, int attrs_expand_generated,
                        int do_build)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int result = 0; /* 0 = failed to compile, 1 = compiled ok */

	cil_db_init(&db);
	if (db == NULL)
		return -1;

	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1;
	}

	if (cil_compile(db) != SEPOL_OK) {
		cil_db_destroy(&db);
		return 0;
	}

	result = 1;

	if (do_build) {
		if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
			/* exercise the downstream too, but harmlessly */
			(void)sepol_policydb_optimize(pdb);
		}
		sepol_policydb_free(pdb);
	}

	cil_db_destroy(&db);
	return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size < 6)
		return 0;

	/* Carve controlling option fields from the first bytes; give libFuzzer
	 * the whole range of each toggle (no clamping to "safe" values). */
	uint8_t ctrl0 = data[0];
	uint8_t ctrl1 = data[1];

	int disable_dontaudit      = (ctrl0 >> 0) & 1;
	int multiple_decls         = (ctrl0 >> 1) & 1;
	int disable_neverallow     = (ctrl0 >> 2) & 1;
	int preserve_tunables      = (ctrl0 >> 3) & 1;
	int attrs_expand_generated = (ctrl0 >> 4) & 1;

	/* mls: -1 (auto), 0, or 1 selected from the fuzz byte */
	int mls;
	switch (ctrl1 % 3) {
	case 0:  mls = -1; break;
	case 1:  mls = 0;  break;
	default: mls = 1;  break;
	}

	/* The remainder is the CIL source text, passed byte-for-byte to the
	 * same public ingestion API the reference harness uses. The seeded PoC
	 * (optional/classpermission/classmap) thus parses identically here once
	 * its leading bytes are consumed as option controls. */
	const uint8_t *payload = data + 2;
	size_t payload_len = size - 2;

	/* First compile: the anchored route into cil_reset_classpermissionset,
	 * driven under the carved option permutation. */
	int r1 = compile_once(payload, payload_len,
	                      disable_dontaudit, multiple_decls,
	                      disable_neverallow, preserve_tunables,
	                      mls, attrs_expand_generated,
	                      /*do_build=*/1);

	/* Second compile: identical input and options, a fresh db object. A
	 * correct implementation must reach the same compile verdict both times;
	 * cil keeps no persisted global state across cil_db objects, so a
	 * divergence indicates leaked/stale state corrupting the reset path. */
	int r2 = compile_once(payload, payload_len,
	                      disable_dontaudit, multiple_decls,
	                      disable_neverallow, preserve_tunables,
	                      mls, attrs_expand_generated,
	                      /*do_build=*/0);

	if (r1 >= 0 && r2 >= 0 && r1 != r2) {
		fprintf(stderr,
		        "[oracle:compile-determinism] same input/options gave "
		        "different compile verdicts: %d vs %d\n", r1, r2);
		abort();
	}

	return 0;
}