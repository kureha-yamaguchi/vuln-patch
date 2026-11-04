#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void quiet_log(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	sepol_policydb_t *pdb2 = NULL;
	void *image = NULL;
	size_t image_len = 0;

	cil_set_log_level(CIL_ERR);
	cil_set_log_handler(quiet_log);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same bytes-to-API mapping as the reference harness. */
	if (cil_add_file(db, (char *)"fuzz", (const char *)data, size) != SEPOL_OK)
		goto exit;

	/* Reaches cil_post_process -> cil_pre_verify -> __cil_verify_map_class
	 * -> __cil_verify_classperms. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	/* New route: serialize the compiled binary policy to an in-memory image
	 * and parse it back into a fresh policydb. The classperms/map-class
	 * results that survived verification must produce a policy that
	 * round-trips. */
	if (sepol_policydb_to_image(NULL, pdb, &image, &image_len) != 0)
		goto exit;

	if (sepol_policydb_create(&pdb2) != 0)
		goto exit;

	if (sepol_policydb_from_image(NULL, image, image_len, pdb2) != 0) {
		fprintf(stderr, "[oracle:image-roundtrip] policy produced by cil_build_policydb could not be re-read (%zu bytes)\n", image_len);
		abort();
	}

	if (sepol_policydb_mls_enabled(pdb) != sepol_policydb_mls_enabled(pdb2)) {
		fprintf(stderr, "[oracle:mls-roundtrip] mls flag changed across image round-trip\n");
		abort();
	}

	if (sepol_policydb_optimize(pdb2) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);

	if (sepol_policydb_write(pdb2, pf) != 0)
		goto exit;

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	free(image);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policydb_free(pdb2);
	sepol_policy_file_free(pf);
	return 0;
}