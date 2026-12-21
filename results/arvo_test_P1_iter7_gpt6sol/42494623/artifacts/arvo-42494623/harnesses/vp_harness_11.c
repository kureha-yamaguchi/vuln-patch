#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void init_db(struct cil_db **db)
{
	cil_db_init(db);
	cil_set_disable_dontaudit(*db, 0);
	cil_set_multiple_decls(*db, 0);
	cil_set_disable_neverallow(*db, 0);
	cil_set_preserve_tunables(*db, 0);
	cil_set_mls(*db, -1);
	cil_set_target_platform(*db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(*db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(*db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	static FILE *sink;
	struct cil_db *db = NULL;
	char preview[512];
	char variant[1024];
	char failure[160];
	char target_ref[32];
	const char *permission;
	int n;

	if (size < 7)
		return 0;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		sink = fopen("/dev/null", "w");
		initialized = 1;
	}

	/*
	 * First compile a surviving classpermission without pruning. The
	 * policy.conf writer is a separate, input-driven traversal performed
	 * before either the pruning attempt or the raw PoC compilation.
	 */
	permission = (data[3] & 1) ? "write" : "read";
	n = snprintf(preview, sizeof(preview),
		     "(class file (read write))"
		     "(classorder (file))"
		     "(classpermission keep_%02x_%02x)"
		     "(classpermissionset keep_%02x_%02x (file (%s)))",
		     data[0], data[2], data[0], data[2], permission);
	if (n > 0 && (size_t)n < sizeof(preview)) {
		init_db(&db);
		if (db != NULL) {
			cil_set_qualified_names(db, data[1] & 1);
			if (cil_add_file(db, "preview", preview, (size_t)n) == SEPOL_OK &&
			    cil_compile(db) == SEPOL_OK && sink != NULL)
				cil_write_policy_conf(sink, db);
			cil_db_destroy(&db);
		}
	}

	/*
	 * Put the target inside an optional while its referring
	 * classpermission survives outside it. Mutations can change the
	 * reference, permission, optional nesting, and pruning trigger.
	 */
	snprintf(target_ref, sizeof(target_ref), "target_%02x", data[0]);
	if (data[2] & 1)
		snprintf(target_ref, sizeof(target_ref), "target_%02x", data[2]);

	if (data[1] & 1) {
		snprintf(failure, sizeof(failure),
			 "(allow absent_%02x absent_%02x (file (read)))",
			 data[4], data[4]);
	} else {
		failure[0] = '\0';
	}

	n = snprintf(variant, sizeof(variant),
		     "(class file (read write))"
		     "(classorder (file))"
		     "(classpermission keep_%02x_%02x)"
		     "(classpermissionset keep_%02x_%02x (%s))"
		     "(optional outer_%02x "
		       "%s"
		       "(classpermission target_%02x)"
		       "(classpermissionset target_%02x (file (%s)))"
		       "%s"
		       "%s"
		     ")",
		     data[0], data[3],
		     data[0], data[3], target_ref,
		     data[5],
		     (data[6] & 1) ? "(optional inner " : "",
		     data[0], data[0], permission,
		     failure,
		     (data[6] & 1) ? ")" : "");
	if (n > 0 && (size_t)n < sizeof(variant)) {
		init_db(&db);
		if (db != NULL) {
			cil_set_qualified_names(db, data[2] & 1);
			if (cil_add_file(db, "variant", variant, (size_t)n) == SEPOL_OK)
				(void)cil_compile(db);
			cil_db_destroy(&db);
		}
	}

	/* Preserve the reference harness's raw bytes-to-API mapping. */
	init_db(&db);
	if (db != NULL) {
		if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
			(void)cil_compile(db);
		cil_db_destroy(&db);
	}

	return 0;
}