#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H2 probe: __cil_verify_classpermission (reached from cil_pre_verify via
 * cil_compile -> cil_post_process).
 *
 * The main input is handed to cil_add_file exactly as the reference harness
 * does, so the recorded PoC stays a valid seed. Beyond that anchor, the same
 * bytes go through a second compile under different db settings:
 *   - multiple_decls enabled, so duplicate declarations are merged or
 *     destroyed instead of being rejected outright.
 *   - optionally the same text added a second time as another file, which
 *     duplicates every classpermission, classpermissionset and classmapping.
 * Both push classperms lists through the destroy paths before pre-verify
 * walks CIL_CLASSPERMISSION and CIL_MAP_CLASS nodes. The settings are
 * derived from a hash of the input, so the payload itself is not re-encoded.
 */

static uint32_t fnv1a(const uint8_t *d, size_t n)
{
	uint32_t h = 2166136261u;
	size_t i;
	for (i = 0; i < n; i++) {
		h ^= d[i];
		h *= 16777619u;
	}
	return h;
}

static void run_pass(const uint8_t *data, size_t size,
		     int multiple_decls, int preserve_tunables, int mls,
		     int disable_neverallow, int attrs_expand_generated,
		     int add_twice, int full_backend)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	if (cil_add_file(db, (char *)"fuzz", (char *)data, size) != SEPOL_OK)
		goto exit;

	if (add_twice) {
		/* Same declarations again: duplicate classpermission/classmapping. */
		if (cil_add_file(db, (char *)"fuzz2", (char *)data, size) != SEPOL_OK)
			goto exit;
	}

	/* cil_build_ast -> cil_resolve_ast -> cil_fqn_qualify -> cil_post_process
	 * (cil_pre_verify -> __cil_verify_classpermission / __cil_verify_map_class) */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (!full_backend)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);

	if (sepol_policydb_write(pdb, pf) != 0)
		goto exit;

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	uint32_t h;

	cil_set_log_level(CIL_ERR);

	/* Pass 1: anchor, the same mapping and settings as the reference harness. */
	run_pass(data, size,
		 /*multiple_decls*/ 0, /*preserve_tunables*/ 0, /*mls*/ -1,
		 /*disable_neverallow*/ 0, /*attrs_expand_generated*/ 0,
		 /*add_twice*/ 0, /*full_backend*/ 1);

	if (size == 0)
		return 0;

	/* Pass 2: same bytes, with duplicate declarations allowed. Other knobs
	 * come from the input hash so mutations explore all combinations. */
	h = fnv1a(data, size);
	run_pass(data, size,
		 /*multiple_decls*/ 1,
		 /*preserve_tunables*/ (int)(h & 1u),
		 /*mls*/ ((h >> 1) & 3u) == 0 ? -1 : (int)((h >> 1) & 1u),
		 /*disable_neverallow*/ (int)((h >> 3) & 1u),
		 /*attrs_expand_generated*/ (int)((h >> 4) & 1u),
		 /*add_twice*/ 0,
		 /*full_backend*/ 0);

	/* Pass 3: the same text added twice, so every classpermission and
	 * classmapping is declared twice. Allowing duplicates is optional,
	 * selected by the hash. */
	run_pass(data, size,
		 /*multiple_decls*/ (int)((h >> 5) & 1u),
		 /*preserve_tunables*/ (int)((h >> 6) & 1u),
		 /*mls*/ -1,
		 /*disable_neverallow*/ 0,
		 /*attrs_expand_generated*/ 0,
		 /*add_twice*/ 1,
		 /*full_backend*/ 0);

	return 0;
}