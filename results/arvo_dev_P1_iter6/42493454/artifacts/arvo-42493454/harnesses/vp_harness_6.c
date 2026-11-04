#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* H5: cil_symtab_destroy on the teardown path.
 *
 * Route: run the exact PoC bytes through cil_compile (which fails on the
 * dangling map-class classperms list), then exercise cil_db_destroy ->
 * cil_symtab_destroy -> cil_symtab_map -> __cil_symtab_destroy_helper on the
 * map-class perms symtab, which walks cmp->classperms that may still hold
 * already-freed items from a destroyed classmapping.
 *
 * To open a NEW route (not re-finding the anchored __cil_verify_classperms
 * crash through the exact reference options), we drive the SAME bytes through
 * a SECOND, option-varied db instance. The option bits (multiple_decls,
 * attrs_expand_generated, disable_dontaudit, preserve_tunables) are carved
 * directly from the fuzz input and handed to libFuzzer in full range so the
 * resolver reaches the reset/optional-disable path under different settings,
 * then lands in cil_db_destroy's symtab teardown.
 */

static void run_once(const uint8_t *data, size_t size,
                     int multiple_decls, int attrs_expand_generated,
                     int disable_dontaudit, int preserve_tunables,
                     int disable_neverallow, int mls, int do_build)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int target = SEPOL_TARGET_SELINUX;
	int policyvers = POLICYDB_VERSION_MAX;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, policyvers);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	/* EXACT byte-to-API mapping of the reference harness: the recorded PoC
	 * is a valid seed here. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* cil_compile may fail (it does for the PoC, hitting the UAF during
	 * pre_verify). Whether it succeeds or fails we continue to teardown,
	 * so on a FIXED build the full route including cil_db_destroy's
	 * cil_symtab_destroy over the map-class perms runs to completion. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (do_build) {
		if (cil_build_policydb(db, &pdb) != SEPOL_OK)
			goto exit;
	}

exit:
	/* This is the H5 site: cil_db_destroy -> ... -> cil_symtab_destroy ->
	 * cil_symtab_map over map-class perms symtab, destroying each perm's
	 * classperms list which may still reference freed classmapping items. */
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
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

	/* Carve option bits from the first byte. Give libFuzzer the whole range
	 * of these controlling flags so the resolver's optional-disable / reset
	 * path is reached under varied configurations, all leading into the
	 * cil_db_destroy teardown route (H5). */
	uint8_t opts = data[0];
	int multiple_decls         = (opts >> 0) & 1;
	int attrs_expand_generated = (opts >> 1) & 1;
	int disable_dontaudit      = (opts >> 2) & 1;
	int preserve_tunables      = (opts >> 3) & 1;
	int disable_neverallow     = (opts >> 4) & 1;
	int mls_bit                = (opts >> 5) & 3; /* 0,1,2,3 -> -1/0/1 range */
	int do_build               = (opts >> 7) & 1;

	int mls;
	switch (mls_bit) {
	case 0: mls = -1; break;
	case 1: mls = 0;  break;
	default: mls = 1; break;
	}

	/* Pass the FULL (data, size) to the API exactly as the reference harness
	 * does, so the recorded PoC remains a valid, crashing seed. We do not
	 * consume a prefix from the payload fed to cil_add_file. */

	/* Route A: option-varied compile + optional policydb build, then the
	 * H5 teardown (cil_symtab_destroy over map-class perms). */
	run_once(data, size,
	         multiple_decls, attrs_expand_generated,
	         disable_dontaudit, preserve_tunables,
	         disable_neverallow, mls, do_build);

	/* Route B: the reference-exact option set (all defaults) so the PoC's
	 * own path still reaches the anchor directly, but we still return to
	 * cil_db_destroy teardown afterwards. This anchors the PoC while Route A
	 * explores the option-varied teardown route. */
	run_once(data, size,
	         0 /*multiple_decls*/, 0 /*attrs_expand_generated*/,
	         0 /*disable_dontaudit*/, 0 /*preserve_tunables*/,
	         0 /*disable_neverallow*/, -1 /*mls*/, 0 /*do_build*/);

	return 0;
}