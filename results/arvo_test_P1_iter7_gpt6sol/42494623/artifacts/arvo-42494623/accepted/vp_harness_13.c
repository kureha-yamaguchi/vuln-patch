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

static void compile_file(const char *name, const uint8_t *bytes, size_t length)
{
	struct cil_db *db = new_db();

	if (db == NULL)
		return;

	if (cil_add_file(db, name, bytes, length) == SEPOL_OK)
		(void)cil_compile(db);

	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	char policy[2048];
	char live[16], dead[16], bad[16], missing[16];
	char outer[16], inner[16], deeper[16], type_name[16];
	const char *reference;
	const char *failure;
	const char *extra_open;
	const char *extra_close;
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size >= 8) {
		snprintf(live, sizeof(live), "h1l%02x", data[0]);
		snprintf(dead, sizeof(dead), "h1d%02x", data[1]);
		snprintf(bad, sizeof(bad), "h1b%02x", data[2]);
		snprintf(missing, sizeof(missing), "h1m%02x", data[3]);
		snprintf(outer, sizeof(outer), "h1o%02x", data[4]);
		snprintf(inner, sizeof(inner), "h1i%02x", data[5]);
		snprintf(deeper, sizeof(deeper), "h1n%02x", data[6]);
		snprintf(type_name, sizeof(type_name), "h1t%02x", data[7]);

		/* The seed selects the nested declaration as the surviving
		 * classpermissionset's target, and an unresolved reference
		 * inside the optional that owns that declaration. */
		reference = (data[0] & 1) ? missing : dead;
		failure = (data[2] & 1) ? dead : missing;
		extra_open = (data[6] & 1) ? "(optional " : "";
		extra_close = (data[6] & 1) ? ")" : "";

		if (data[6] & 1) {
			n = snprintf(policy, sizeof(policy),
				"(class file (read))"
				"(classorder (file))"
				"(type %s)"
				"(optional %s"
				" (classpermission %s)"
				" (classpermissionset %s %s)"
				" %s%s"
				"  (optional %s"
				"   (classpermission %s)"
				"   (classpermissionset %s (file (read)))"
				"   (classpermission %s)"
				"   (classpermissionset %s %s)"
				"  )%s"
				")",
				type_name, outer, live, live, reference,
				extra_open, deeper, inner, dead, dead,
				bad, bad, failure, extra_close);
		} else {
			n = snprintf(policy, sizeof(policy),
				"(class file (read))"
				"(classorder (file))"
				"(type %s)"
				"(optional %s"
				" (classpermission %s)"
				" (classpermissionset %s %s)"
				" (optional %s"
				"  (classpermission %s)"
				"  (classpermissionset %s (file (read)))"
				"  (classpermission %s)"
				"  (classpermissionset %s %s)"
				" )"
				")",
				type_name, outer, live, live, reference,
				inner, dead, dead, bad, bad, failure);
		}

		if (n > 0 && (size_t)n < sizeof(policy))
			compile_file("h1-classpermissionset",
				     (const uint8_t *)policy, (size_t)n);

		/* A later resolution failure tests whether the surviving set
		 * retains the same borrowed target across resolution passes. */
		n = snprintf(policy, sizeof(policy),
			"(class file (read))"
			"(classorder (file))"
			"(type %s)"
			"(optional %s"
			" (classpermission %s)"
			" (classpermissionset %s %s)"
			" (optional %s"
			"  (classpermission %s)"
			"  (classpermissionset %s (file (read)))"
			"  (allow %s %s (file (read)))"
			" )"
			")",
			type_name, outer, live, live, reference,
			inner, dead, dead,
			(data[4] & 1) ? missing : type_name, type_name);

		if (n > 0 && (size_t)n < sizeof(policy))
			compile_file("h1-late-resolution",
				     (const uint8_t *)policy, (size_t)n);
	}

	/* Preserve the reference target's exact bytes-to-API mapping. */
	compile_file("fuzz", data, size);
	return 0;
}