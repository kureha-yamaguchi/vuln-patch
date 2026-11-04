#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Route variant: same bytes -> cil_add_file mapping as secilc-fuzzer, but
 *  - routes all CIL diagnostics (including the cil_tree_log() calls emitted
 *    by __cil_verify_classperms on its error paths) through a custom log
 *    handler at a verbose level, so log-path formatting of freed/stale
 *    classperm data is exercised;
 *  - varies db options (handle_unknown, attrs_expand_size, mls, tunables)
 *    from a hash of the input without changing the bytes fed to the parser;
 *  - after a successful compile, drives the post-processed DB through
 *    cil_write_policy_conf and the *_to_string emitters, which walk the
 *    same class / map-class / classpermission structures that pre-verify
 *    checked.
 */

static unsigned long g_log_bytes;

static void fuzz_log_handler(int lvl, const char *msg)
{
	(void)lvl;
	if (msg)
		g_log_bytes += strlen(msg);
}

static uint32_t hash_input(const uint8_t *data, size_t size)
{
	uint32_t h = 2166136261u;
	size_t i;
	for (i = 0; i < size; i++) {
		h ^= data[i];
		h *= 16777619u;
	}
	return h;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	char *out = NULL;
	size_t out_size = 0;
	uint32_t h = hash_input(data, size);

	int handle_unknown_vals[3] = { SEPOL_DENY_UNKNOWN, SEPOL_REJECT_UNKNOWN, SEPOL_ALLOW_UNKNOWN };
	int mls_vals[3] = { -1, 0, 1 };

	cil_set_log_handler(fuzz_log_handler);
	cil_set_log_level((h & 1) ? CIL_INFO : CIL_WARN);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, (h >> 1) & 1);
	cil_set_multiple_decls(db, (h >> 2) & 1);
	cil_set_disable_neverallow(db, (h >> 3) & 1);
	cil_set_preserve_tunables(db, (h >> 4) & 1);
	cil_set_mls(db, mls_vals[((h >> 5) & 0xff) % 3]);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, (h >> 13) & 1);
	cil_set_attrs_expand_size(db, ((h >> 14) & 7) + 1);
	cil_set_handle_unknown(db, handle_unknown_vals[((h >> 17) & 0xff) % 3]);

	/* Same bytes-to-API mapping as the reference harness. */
	if (cil_add_file(db, "fuzz", (char *)data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	/* Walk the post-processed AST (classes, map classes, classperms). */
	cil_write_policy_conf(dev_null, db);

	if (cil_userprefixes_to_string(db, &out, &out_size) == SEPOL_OK) {
		free(out);
	}
	out = NULL;
	out_size = 0;
	if (cil_selinuxusers_to_string(db, &out, &out_size) == SEPOL_OK) {
		free(out);
	}
	out = NULL;
	out_size = 0;
	if (cil_filecons_to_string(db, &out, &out_size) == SEPOL_OK) {
		free(out);
	}
	out = NULL;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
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
	return 0;
}