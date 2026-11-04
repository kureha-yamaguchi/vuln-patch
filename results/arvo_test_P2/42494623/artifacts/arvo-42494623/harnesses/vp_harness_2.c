#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Route: the same bytes (passed verbatim to cil_add_file, exactly like the
 * reference harness) are compiled under an option set chosen from a cheap
 * hash of the input. That varies how optional and tunable blocks are resolved
 * and reset (preserve_tunables turns tunableif into booleanif), so the reset
 * walk sees different node shapes. After a successful compile the compiled AST
 * is driven through the policy.conf writer (cil_te_rules_to_policy etc.), the
 * semanage-style string exporters, and binary policy generation/writing.
 *
 * Finally the same input is compiled into a fresh db with identical options.
 * Compilation is deterministic, so the two results must agree. A mismatch
 * points to state corruption, for example a reset that left dangling data.
 */

struct opts {
	int disable_dontaudit;
	int multiple_decls;
	int disable_neverallow;
	int preserve_tunables;
	int mls;
	int handle_unknown;
	int attrs_expand_generated;
	unsigned attrs_expand_size;
};

static void configure(struct cil_db *db, const struct opts *o)
{
	cil_set_disable_dontaudit(db, o->disable_dontaudit);
	cil_set_multiple_decls(db, o->multiple_decls);
	cil_set_disable_neverallow(db, o->disable_neverallow);
	cil_set_preserve_tunables(db, o->preserve_tunables);
	cil_set_mls(db, o->mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, o->attrs_expand_generated);
	cil_set_attrs_expand_size(db, o->attrs_expand_size);
	cil_set_handle_unknown(db, o->handle_unknown);
}

static void derive_opts(const uint8_t *data, size_t size, struct opts *o)
{
	uint32_t h = 2166136261u;
	size_t i;
	for (i = 0; i < size; i++) {
		h ^= data[i];
		h *= 16777619u;
	}
	o->disable_dontaudit = (h >> 0) & 1;
	o->multiple_decls = (h >> 1) & 1;
	o->disable_neverallow = (h >> 2) & 1;
	o->preserve_tunables = (h >> 3) & 1;
	switch ((h >> 4) % 3) {
	case 0: o->mls = -1; break;
	case 1: o->mls = 0; break;
	default: o->mls = 1; break;
	}
	switch ((h >> 6) % 3) {
	case 0: o->handle_unknown = SEPOL_DENY_UNKNOWN; break;
	case 1: o->handle_unknown = SEPOL_REJECT_UNKNOWN; break;
	default: o->handle_unknown = SEPOL_ALLOW_UNKNOWN; break;
	}
	o->attrs_expand_generated = (h >> 8) & 1;
	o->attrs_expand_size = 1 + ((h >> 9) % 4);
}

static int run_full(const uint8_t *data, size_t size, const struct opts *o)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	char *out = NULL;
	size_t out_size = 0;
	int rc;

	cil_db_init(&db);
	configure(db, o);

	rc = cil_add_file(db, "fuzz", (char *)data, size);
	if (rc != SEPOL_OK)
		goto exit;

	rc = cil_compile(db);
	if (rc != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null != NULL)
		cil_write_policy_conf(dev_null, db);

	if (cil_filecons_to_string(db, &out, &out_size) == SEPOL_OK)
		free(out);
	out = NULL;
	if (cil_selinuxusers_to_string(db, &out, &out_size) == SEPOL_OK)
		free(out);
	out = NULL;
	if (cil_userprefixes_to_string(db, &out, &out_size) == SEPOL_OK)
		free(out);
	out = NULL;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	if (dev_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);
	sepol_policydb_write(pdb, pf);

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return rc;
}

static int run_compile_only(const uint8_t *data, size_t size, const struct opts *o)
{
	struct cil_db *db = NULL;
	int rc;

	cil_db_init(&db);
	configure(db, o);

	rc = cil_add_file(db, "fuzz", (char *)data, size);
	if (rc == SEPOL_OK)
		rc = cil_compile(db);

	cil_db_destroy(&db);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct opts o;
	int rc1, rc2;

	cil_set_log_level(CIL_ERR);

	derive_opts(data, size, &o);

	rc1 = run_full(data, size, &o);
	rc2 = run_compile_only(data, size, &o);

	if ((rc1 == SEPOL_OK) != (rc2 == SEPOL_OK)) {
		fprintf(stderr,
			"[oracle:cil-compile-determinism] same input/options compiled "
			"with rc=%d then rc=%d\n", rc1, rc2);
		abort();
	}

	return 0;
}