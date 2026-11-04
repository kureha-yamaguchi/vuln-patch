#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stddef.h>

/*
 * Route: same bytes -> cil_add_file -> cil_compile (anchor; reaches
 * cil_resolve_ast -> cil_reset_ast -> __cil_reset_node when an optional is
 * disabled).  Unlike the reference harness, the compile options are derived
 * from the input content so that the reset/re-resolve loop is exercised under
 * multiple_decls / preserve_tunables / mls / xen variants (different declaration
 * and booleanif handling during optional disabling).  After a successful
 * compile, the produced binary policy is round-tripped through the in-memory
 * image API (sepol_policydb_to_image -> sepol_policy_file_set_mem ->
 * sepol_policydb_read), and a simple invariant is checked.
 */

static void quiet_log(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

static void malloc_err(void)
{
	abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	sepol_policydb_t *pdb2 = NULL;
	struct sepol_policy_file *pf = NULL;
	void *img = NULL;
	size_t img_len = 0;
	uint32_t h = 2166136261u;
	size_t i;

	/* Derive option bits from the content without consuming any bytes. */
	for (i = 0; i < size; i++) {
		h ^= data[i];
		h *= 16777619u;
	}

	cil_set_log_level(CIL_ERR);
	cil_set_log_handler(quiet_log);
	cil_set_malloc_error_handler(malloc_err);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, (h >> 0) & 1);
	cil_set_multiple_decls(db, (h >> 1) & 1);
	cil_set_disable_neverallow(db, (h >> 2) & 1);
	cil_set_preserve_tunables(db, (h >> 3) & 1);
	switch ((h >> 4) & 3) {
	case 0: cil_set_mls(db, -1); break;
	case 1: cil_set_mls(db, 0); break;
	default: cil_set_mls(db, 1); break;
	}
	cil_set_target_platform(db, ((h >> 6) & 7) == 0 ? SEPOL_TARGET_XEN : SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, (h >> 9) & 1);

	if (cil_add_file(db, "fuzz", (char *)data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if ((h >> 10) & 1) {
		if (sepol_policydb_optimize(pdb) != SEPOL_OK)
			goto exit;
	}

	/* In-memory image round trip. */
	if (sepol_policydb_to_image(NULL, pdb, &img, &img_len) != 0)
		goto exit;
	if (img == NULL || img_len == 0)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;
	sepol_policy_file_set_mem(pf, (char *)img, img_len);

	if (sepol_policydb_create(&pdb2) != 0)
		goto exit;

	if (sepol_policydb_read(pdb2, pf) != 0) {
		fprintf(stderr, "[oracle:image-reread] policy image produced by "
			"sepol_policydb_to_image could not be read back (len=%zu)\n",
			img_len);
		abort();
	}

	if (sepol_policydb_mls_enabled(pdb) != sepol_policydb_mls_enabled(pdb2)) {
		fprintf(stderr, "[oracle:mls-roundtrip] mls flag changed across "
			"image round trip\n");
		abort();
	}

exit:
	if (pf != NULL)
		sepol_policy_file_free(pf);
	free(img);
	sepol_policydb_free(pdb2);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	return 0;
}