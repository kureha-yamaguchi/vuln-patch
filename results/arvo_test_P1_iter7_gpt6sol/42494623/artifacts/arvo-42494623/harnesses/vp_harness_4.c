#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void configure_db(struct cil_db *db)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	struct cil_db *db = NULL;
	char victim[32], holder[32], missing[32];
	char variant[1024];
	const char *reference;
	const char *source;
	const char *inner_open;
	const char *inner_close;
	int length;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size < 16 || size > 16384)
		return 0;

	/* Encode complete byte values as CIL identifiers, without restricting
	 * the values the fuzzer can assign to the controlling fields. */
	snprintf(victim, sizeof(victim), "victim_%02x%02x%02x%02x",
		 data[8], data[9], data[10], data[11]);
	snprintf(holder, sizeof(holder), "holder_%02x%02x",
		 data[12], data[13]);
	snprintf(missing, sizeof(missing), "absent_%02x%02x",
		 data[14], data[15]);

	reference = (data[0] & 1) ? holder : victim;
	source = (data[1] & 1) ? missing : "target_t";
	inner_open = (data[2] & 1)
		? "(optional inner (optional deeper "
		: "(optional inner ";
	inner_close = (data[2] & 1) ? "))" : ")";

	/*
	 * Resolve a direct classpermission-set reference in the surviving
	 * holder before a later unresolved reference disables the optional
	 * containing its target. This exercises re-resolution of that direct
	 * reference, rather than a classmapping reference.
	 */
	length = snprintf(variant, sizeof(variant),
		"(class file (read write))"
		"(classorder (file))"
		"(type target_t)"
		"(optional outer "
		  "(classpermission %s)"
		  "(classpermissionset %s %s)"
		  "%s"
		    "(classpermission %s)"
		    "(classpermissionset %s (file (read)))"
		    "(allow %s target_t (file (read)))"
		  "%s"
		")",
		holder, holder, reference, inner_open,
		victim, victim, source, inner_close);

	if (length > 0 && (size_t)length < sizeof(variant)) {
		cil_db_init(&db);
		if (db != NULL) {
			configure_db(db);
			if (cil_add_file(db, "direct-set-variant",
					 (const uint8_t *)variant,
					 (size_t)length) == SEPOL_OK)
				(void)cil_compile(db);
			cil_db_destroy(&db);
		}
	}

	/* Preserve the recorded seed's original bytes-to-API mapping. */
	cil_db_init(&db);
	if (db != NULL) {
		configure_db(db);
		if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
			(void)cil_compile(db);
		cil_db_destroy(&db);
	}

	return 0;
}