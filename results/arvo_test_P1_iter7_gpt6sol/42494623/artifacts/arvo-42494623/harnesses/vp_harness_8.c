#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static struct cil_db *new_db(void)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return NULL;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	struct cil_db *db;
	char input[1024], call[64], failure[128];
	const char *before = "", *inside = "", *after = "";
	const char *failure_inside, *failure_after;
	unsigned ref_byte;
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}
	if (size < 16 || size > 32768)
		return 0;

	/*
	 * First expand a macro containing a classmapping. The mapping is
	 * placed in an optional that can survive removal of the nested
	 * optional declaring its classpermission. All identifier bytes are
	 * represented in full as hex, rather than restricted to a safe
	 * subset of their values.
	 */
	n = snprintf(call, sizeof(call), "(call mc_%02x%02x)",
		     data[3], data[4]);
	if (n < 0 || (size_t)n >= sizeof(call))
		return 0;

	switch (data[14] & 3) {
	case 0: before = call; break;
	case 1: after = call; break;
	case 2: inside = call; break;
	default: before = after = call; break;
	}

	ref_byte = (data[15] & 0x80) ? data[13] : data[10];
	n = snprintf(failure, sizeof(failure),
		     "(allow missing_%02x%02x missing_%02x%02x (cf (rd)))",
		     data[11], data[12], data[11], data[12]);
	if (n < 0 || (size_t)n >= sizeof(failure))
		return 0;

	failure_inside = (data[15] & 0x10) ? "" : failure;
	failure_after = (data[15] & 0x10) ? failure : "";

	n = snprintf(input, sizeof(input),
		     "(class cf (rd))"
		     "(classmap map_%02x%02x (p_%02x%02x))"
		     "(macro mc_%02x%02x ()"
		       "(classmapping map_%02x%02x p_%02x%02x"
		         " (cp_%02x%02x)))"
		     "(optional op_%02x%02x"
		       "%s"
		       "(optional in_%02x%02x"
		         "(classpermission cp_%02x%02x)"
		         "%s%s)"
		       "%s%s)",
		     data[0], data[1], data[2], data[5],
		     data[3], data[4],
		     data[0], data[1], data[2], data[5],
		     data[9], ref_byte,
		     data[6], data[7],
		     before,
		     data[7], data[8],
		     data[9], data[10],
		     inside, failure_inside,
		     after, failure_after);

	if (n >= 0 && (size_t)n < sizeof(input)) {
		db = new_db();
		if (db != NULL) {
			if (cil_add_file(db, "macro-fuzz",
					 (const uint8_t *)input, (size_t)n) == SEPOL_OK)
				(void)cil_compile(db);
			cil_db_destroy(&db);
		}
	}

	/* Preserve the recorded PoC's unmodified bytes-to-API mapping. */
	db = new_db();
	if (db != NULL) {
		if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
			(void)cil_compile(db);
		cil_db_destroy(&db);
	}
	return 0;
}