#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Route H3: drive map-class / classmapping policies through the whole
 * cil_compile() -> cil_post_process() -> cil_post_db() pipeline (where
 * __evaluate_map_class / __evaluate_map_perm_classperms walk the map perm
 * classperms lists), then push the resulting kernel policy through an
 * in-memory write/read round trip (sepol_policy_file_set_mem,
 * sepol_policy_file_get_len, sepol_policydb_create, sepol_policydb_read),
 * which no accepted harness exercises. A second compile with
 * multiple_decls enabled reaches the duplicate-declaration paths that can
 * destroy a classmapping while a map perm still points at it.
 */

static void quiet_log(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

static int compile_once(const uint8_t *data, size_t size, int multiple_decls,
			int preserve_tunables, int mls, sepol_policydb_t **pdb_out)
{
	struct cil_db *db = NULL;
	int rc = -1;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (char *)data, size) != SEPOL_OK)
		goto out;
	if (cil_compile(db) != SEPOL_OK) {
		rc = 1;
		goto out;
	}
	rc = 0;
	if (pdb_out) {
		if (cil_build_policydb(db, pdb_out) != SEPOL_OK) {
			*pdb_out = NULL;
			rc = 2;
		}
	}
out:
	cil_db_destroy(&db);
	return rc;
}

/* Serialize pdb to a heap buffer via the PF_LEN sizing pass. */
static char *write_to_mem(sepol_policydb_t *pdb, size_t *out_len)
{
	struct sepol_policy_file *pf = NULL;
	size_t len = 0;
	char *buf = NULL;

	if (sepol_policy_file_create(&pf) != 0)
		return NULL;
	sepol_policy_file_set_mem(pf, NULL, 0);
	if (sepol_policydb_write(pdb, pf) != 0)
		goto fail;
	if (sepol_policy_file_get_len(pf, &len) != 0 || len == 0)
		goto fail;
	sepol_policy_file_free(pf);
	pf = NULL;

	buf = malloc(len);
	if (!buf)
		return NULL;
	if (sepol_policy_file_create(&pf) != 0)
		goto fail;
	sepol_policy_file_set_mem(pf, buf, len);
	if (sepol_policydb_write(pdb, pf) != 0)
		goto fail;
	sepol_policy_file_free(pf);
	*out_len = len;
	return buf;
fail:
	if (pf)
		sepol_policy_file_free(pf);
	free(buf);
	return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	sepol_policydb_t *pdb = NULL;
	char *img = NULL;
	size_t img_len = 0;
	uint32_t h = 2166136261u;
	size_t i;
	int rc1;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		cil_set_log_handler(quiet_log);
		initialized = 1;
	}

	/* Derive variant options from the bytes without consuming any, so the
	 * policy text is passed through exactly as the reference harness does. */
	for (i = 0; i < size; i++) {
		h ^= data[i];
		h *= 16777619u;
	}

	/* 1) Anchor: reference options, full compile incl. post_db evaluation
	 *    of map classes (__evaluate_map_class). */
	rc1 = compile_once(data, size, 0, 0, -1, &pdb);

	/* 2) New route: in-memory write -> read round trip of the produced
	 *    kernel policy. Anything we just wrote must be readable again. */
	if (rc1 == 0 && pdb != NULL) {
		if (sepol_policydb_optimize(pdb) == SEPOL_OK) {
			img = write_to_mem(pdb, &img_len);
			if (img) {
				struct sepol_policy_file *pf = NULL;
				sepol_policydb_t *pdb2 = NULL;
				if (sepol_policy_file_create(&pf) == 0 &&
				    sepol_policydb_create(&pdb2) == 0) {
					sepol_policy_file_set_mem(pf, img, img_len);
					if (sepol_policydb_read(pdb2, pf) != 0) {
						fprintf(stderr, "[oracle:roundtrip_read] freshly written policy (%zu bytes) failed to read back\n", img_len);
						abort();
					}
					{
						size_t len2 = 0;
						char *img2 = write_to_mem(pdb2, &len2);
						free(img2);
					}
				}
				if (pdb2)
					sepol_policydb_free(pdb2);
				if (pf)
					sepol_policy_file_free(pf);
				free(img);
			}
		}
	}
	if (pdb)
		sepol_policydb_free(pdb);

	/* 3) Variant compile: multiple_decls / preserve_tunables / mls chosen
	 *    from the input hash, opening the duplicate-declaration destroy
	 *    paths that can free a classmapping still referenced by a map perm
	 *    before cil_post_db evaluates it. */
	{
		int md = 1;
		int pt = (int)((h >> 1) & 1);
		int mls = (int)((h >> 2) & 3) == 3 ? -1 : (int)((h >> 2) & 1);
		(void)compile_once(data, size, md, pt, mls, NULL);
	}

	return 0;
}