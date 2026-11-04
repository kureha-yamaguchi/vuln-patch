#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Route: the same CIL bytes go through cil_compile (pre-verify, map-class
 * classperms verification). On success the result is serialised with
 * sepol_policydb_to_image, read back with sepol_policydb_from_image and
 * serialised again. That image round trip is a route no other harness takes.
 * The bytes are then compiled a second time under a different option set,
 * chosen from the input, which re-enters cil_pre_verify with a different
 * tunable / declaration configuration.
 */

static void fuzz_malloc_error(void)
{
	fprintf(stderr, "[oracle:cil-oom] cil malloc error handler invoked\n");
	abort();
}

static void quiet_log(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

static void setup_db(struct cil_db *db, int disable_dontaudit, int multiple_decls,
		     int disable_neverallow, int preserve_tunables, int mls,
		     int attrs_expand_generated)
{
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);
}

static void image_round_trip(sepol_policydb_t *pdb)
{
	sepol_handle_t *h = NULL;
	void *img1 = NULL, *img2 = NULL;
	size_t len1 = 0, len2 = 0;
	sepol_policydb_t *p2 = NULL;

	h = sepol_handle_create();
	if (!h)
		return;
	sepol_msg_set_callback(h, NULL, NULL);

	if (sepol_policydb_to_image(h, pdb, &img1, &len1) < 0)
		goto out;

	if (sepol_policydb_create(&p2) < 0)
		goto out;

	if (sepol_policydb_from_image(h, img1, len1, p2) < 0) {
		fprintf(stderr, "[oracle:image-roundtrip] policy written by libsepol (%zu bytes) cannot be read back\n", len1);
		abort();
	}

	(void)sepol_policydb_mls_enabled(p2);

	if (sepol_policydb_to_image(h, p2, &img2, &len2) < 0) {
		fprintf(stderr, "[oracle:image-roundtrip] re-read policy cannot be serialised again\n");
		abort();
	}

out:
	free(img1);
	free(img2);
	if (p2)
		sepol_policydb_free(p2);
	sepol_handle_destroy(h);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	uint8_t sel = 0;

	if (size == 0)
		return 0;

	/* Option selector read from the input, without consuming or altering it. */
	sel = data[size - 1] ^ data[size / 2];

	cil_set_log_level(CIL_ERR);
	cil_set_log_handler(quiet_log);
	cil_set_malloc_error_handler(fuzz_malloc_error);

	/* Pass 1: same byte mapping as the reference harness. */
	cil_db_init(&db);
	setup_db(db, 0, 0, 0, 0, -1, 0);

	if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK)
		goto pass2;

	if (cil_compile(db) != SEPOL_OK)
		goto pass2;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto pass2;

	image_round_trip(pdb);

pass2:
	cil_db_destroy(&db);
	if (pdb) {
		sepol_policydb_free(pdb);
		pdb = NULL;
	}

	/* Pass 2: same bytes, a different option configuration. */
	cil_db_init(&db);
	setup_db(db, sel & 1, (sel >> 1) & 1, (sel >> 2) & 1, 1,
		 (sel & 8) ? 1 : -1, (sel >> 4) & 1);

	if (cil_add_file(db, "fuzz2", (const char *)data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	image_round_trip(pdb);

exit:
	cil_db_destroy(&db);
	if (pdb)
		sepol_policydb_free(pdb);
	return 0;
}