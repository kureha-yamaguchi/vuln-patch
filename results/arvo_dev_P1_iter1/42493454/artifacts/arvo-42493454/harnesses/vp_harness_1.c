#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Probes the root cause of the UAF in __cil_verify_classperms: a classperms
 * list of a map class permission still points at classperms_set / classperms
 * data that was freed when the owning classmapping (or a classpermissionset)
 * was destroyed, e.g. via disabled optionals, tunableif, in-statements or
 * blockinherit/macro copies. Different db options change which subtrees get
 * destroyed or reset during resolution, so the same input is compiled under
 * several configurations.
 *
 * The input bytes are passed to cil_add_file exactly as in the reference
 * harness. Configuration choices come from a hash of the input, not from
 * consumed bytes, so the recorded PoC stays a valid seed.
 */

static uint32_t hash_bytes(const uint8_t *data, size_t size)
{
	uint32_t h = 2166136261u;
	size_t i;
	for (i = 0; i < size; i++) {
		h ^= data[i];
		h *= 16777619u;
	}
	return h;
}

static void run_one(const uint8_t *data, size_t size,
		    int disable_dontaudit, int multiple_decls,
		    int disable_neverallow, int preserve_tunables,
		    int mls, int attrs_expand_generated,
		    int do_extra_outputs, int do_binary)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	/* Same bytes-to-API mapping as the reference harness. */
	if (cil_add_file(db, "fuzz", (char *)data, size) != SEPOL_OK)
		goto exit;

	/* Reaches cil_post_process -> cil_pre_verify -> __cil_verify_map_class. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (do_extra_outputs) {
		char *out = NULL;
		size_t out_size = 0;

		if (cil_selinux_users_to_string(db, &out, &out_size) == SEPOL_OK)
			free(out);
		out = NULL;
		out_size = 0;
		if (cil_userprefixes_to_string(db, &out, &out_size) == SEPOL_OK)
			free(out);
		out = NULL;
		out_size = 0;
		if (cil_filecons_to_string(db, &out, &out_size) == SEPOL_OK)
			free(out);
	}

	if (!do_binary)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);

	(void)sepol_policydb_write(pdb, pf);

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

	/* Pass 1: exact reference configuration (anchors the PoC). */
	run_one(data, size, 0, 0, 0, 0, -1, 0, 1, 1);

	if (size == 0)
		return 0;

	h = hash_bytes(data, size);

	/*
	 * Pass 2: preserve tunables keeps tunableif subtrees (classmappings /
	 * classpermissionsets inside them are not destroyed the same way);
	 * multiple_decls changes duplicate-declaration handling which affects
	 * which nodes are freed. Pick other toggles from the hash.
	 */
	run_one(data, size,
		(h >> 0) & 1,
		1,
		(h >> 1) & 1,
		1,
		((h >> 2) & 1) ? 1 : 0,
		(h >> 3) & 1,
		0, 0);

	/*
	 * Pass 3: the inverse tunable/decls setting with a hash-chosen MLS
	 * mode, plus the binary backend, to drive classperms evaluation
	 * (__evaluate_map_class) after pre-verify as well.
	 */
	run_one(data, size,
		(h >> 4) & 1,
		(h >> 5) & 1,
		(h >> 6) & 1,
		0,
		((h >> 7) & 3) == 0 ? 0 : (((h >> 7) & 3) == 1 ? 1 : -1),
		(h >> 9) & 1,
		(h >> 10) & 1,
		1);

	return 0;
}