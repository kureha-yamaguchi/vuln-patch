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
	if (*db == NULL)
		return;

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
	struct cil_db *db = NULL;
	char variant[1024];
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size < 4 || size > 65536)
		return 0;

	/*
	 * Resolve a mapping into a map permission, then disable the nested
	 * optional that supplied its classpermission. The surviving allow
	 * rule precedes the mapping in the AST: its reset is a separate
	 * class-permissions-list path from the recorded mapping reset.
	 *
	 * Hexadecimal names preserve every value of the controlling bytes
	 * while keeping the generated CIL identifiers syntactically valid.
	 */
	n = snprintf(variant, sizeof(variant),
		"(class file (read))"
		"(classorder (file))"
		"(type fuzz_type)"
		"(optional fuzz_outer"
		  "(optional fuzz_inner"
		    "(classpermission fuzz_cp_%02x%02x)"
		    "(classpermissionset fuzz_cp_%02x%02x (file (read)))"
		    "(allow fuzz_missing_%02x%02x fuzz_missing_%02x%02x "
		           "(file (read)))"
		  ")"
		  "(allow fuzz_type fuzz_type (fuzz_cp_%02x%02x))"
		  "(classmapping fuzz_map_%02x fuzz_perm_%02x "
		                 "(fuzz_cp_%02x%02x))"
		")"
		"(classmap fuzz_map_%02x (fuzz_perm_%02x))",
		data[0], data[1], data[0], data[1],
		data[2], data[3], data[2], data[3],
		data[0], data[1],
		data[2], data[3], data[0], data[1],
		data[2], data[3]);

	if (n > 0 && (size_t)n < sizeof(variant)) {
		init_db(&db);
		if (db != NULL) {
			if (cil_add_file(db, "mapping-variant",
					 (const uint8_t *)variant, (size_t)n) == SEPOL_OK)
				(void)cil_compile(db);
			cil_db_destroy(&db);
		}
	}

	/* Preserve the reference harness's exact mapping of the PoC bytes. */
	init_db(&db);
	if (db != NULL) {
		if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
			(void)cil_compile(db);
		cil_db_destroy(&db);
	}

	return 0;
}