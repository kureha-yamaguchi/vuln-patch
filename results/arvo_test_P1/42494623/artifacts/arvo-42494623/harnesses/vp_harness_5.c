#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void fuzz_malloc_error_handler(void)
{
	fprintf(stderr, "[oracle:malloc] cil allocation failure\n");
	abort();
}

static void fuzz_log_handler(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	sepol_policydb_t *pdb2 = NULL;
	void *image = NULL;
	size_t image_len = 0;
	void *image2 = NULL;
	size_t image2_len = 0;
	uint8_t knobs = 0;
	size_t i;

	if (size == 0)
		return 0;

	/* Derive option knobs from the input without altering the bytes
	 * fed to the parser (the PoC remains a valid seed). */
	for (i = 0; i < size; i++)
		knobs = (uint8_t)(knobs * 31u + data[i]);

	cil_set_log_level(CIL_ERR);
	cil_set_log_handler(fuzz_log_handler);
	cil_set_malloc_error_handler(fuzz_malloc_error_handler);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, (knobs >> 0) & 1);
	cil_set_multiple_decls(db, (knobs >> 1) & 1);
	cil_set_disable_neverallow(db, (knobs >> 2) & 1);
	cil_set_preserve_tunables(db, (knobs >> 3) & 1);
	cil_set_mls(db, ((knobs >> 4) & 1) ? 1 : -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, (knobs >> 5) & 1);

	if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	/* New route: serialize to an in-memory image and read it back. */
	if (sepol_policydb_to_image(NULL, pdb, &image, &image_len) != 0)
		goto exit;

	if (sepol_policydb_create(&pdb2) != 0)
		goto exit;

	if (sepol_policydb_from_image(NULL, image, image_len, pdb2) != 0) {
		fprintf(stderr, "[oracle:image-roundtrip] freshly written image rejected on read\n");
		abort();
	}

	if (sepol_policydb_to_image(NULL, pdb2, &image2, &image2_len) != 0) {
		fprintf(stderr, "[oracle:image-roundtrip] re-read policy could not be written\n");
		abort();
	}

exit:
	free(image);
	free(image2);
	if (pdb2)
		sepol_policydb_free(pdb2);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	return 0;
}