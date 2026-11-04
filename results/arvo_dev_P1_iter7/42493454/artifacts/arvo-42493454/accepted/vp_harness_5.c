#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H5 route: drive the fuzzed CIL text (the same bytes, passed verbatim to
 * cil_add_file exactly like the reference harness) through compilations
 * that exercise the reset / re-resolve machinery (cil_reset_ast ->
 * cil_reset_class -> cil_symtab_map over map perms -> cil_reset_classperms).
 *
 * Pass 1 runs with multiple_decls enabled, so duplicate / re-declared nodes
 * (including classmappings) are accepted and their redundant AST nodes are
 * destroyed. That is the "classperms freed while still referenced" lifetime
 * path. Pass 1 also feeds binary-generation knobs (handle_unknown,
 * attrs_expand_size) and the db string exporters (filecons, selinuxusers,
 * userprefixes). Pass 2 is the reference configuration used for the anchor.
 */

static void quiet_log(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

static uint32_t cheap_hash(const uint8_t *data, size_t size)
{
	uint32_t h = 2166136261u;
	size_t i;
	for (i = 0; i < size; i++) {
		h ^= data[i];
		h *= 16777619u;
	}
	return h;
}

static void setup_db(struct cil_db *db, int multiple_decls)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

static void export_strings(struct cil_db *db)
{
	char *out = NULL;
	size_t sz = 0;

	if (cil_filecons_to_string(db, &out, &sz) == SEPOL_OK) {
		free(out);
	}
	out = NULL;
	sz = 0;
	if (cil_selinuxusers_to_string(db, &out, &sz) == SEPOL_OK) {
		free(out);
	}
	out = NULL;
	sz = 0;
	if (cil_userprefixes_to_string(db, &out, &sz) == SEPOL_OK) {
		free(out);
	}
}

static void write_pdb(sepol_policydb_t *pdb)
{
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		return;
	if (sepol_policy_file_create(&pf) == 0) {
		sepol_policy_file_set_fp(pf, dev_null);
		(void)sepol_policydb_write(pdb, pf);
		sepol_policy_file_free(pf);
	}
	fclose(dev_null);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	uint32_t h;
	int handle_unknown_choices[3] = { 0, 2, 4 }; /* allow / deny / reject */

	if (!initialized) {
		cil_set_log_handler(quiet_log);
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size == 0)
		return 0;

	h = cheap_hash(data, size);

	/* ---- Pass 1: multiple_decls path (duplicate / re-declared nodes) ---- */
	cil_db_init(&db);
	if (db != NULL) {
		setup_db(db, 1);
		cil_set_handle_unknown(db, handle_unknown_choices[h % 3]);
		cil_set_attrs_expand_size(db, (h >> 8) & 0xff);

		if (cil_add_file(db, "fuzz", (char *)data, size) == SEPOL_OK &&
		    cil_compile(db) == SEPOL_OK) {
			export_strings(db);
			if (cil_build_policydb(db, &pdb) == SEPOL_OK && pdb != NULL) {
				write_pdb(pdb);
			}
		}
		if (pdb != NULL) {
			sepol_policydb_free(pdb);
			pdb = NULL;
		}
		cil_db_destroy(&db);
		db = NULL;
	}

	/* ---- Pass 2: reference configuration (anchor) ---- */
	cil_db_init(&db);
	if (db == NULL)
		return 0;
	setup_db(db, 0);

	if (cil_add_file(db, "fuzz", (char *)data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	export_strings(db);

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	write_pdb(pdb);

exit:
	cil_db_destroy(&db);
	if (pdb != NULL)
		sepol_policydb_free(pdb);
	return 0;
}