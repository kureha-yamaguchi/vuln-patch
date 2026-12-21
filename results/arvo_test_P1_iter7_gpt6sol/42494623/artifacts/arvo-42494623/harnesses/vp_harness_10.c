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
	struct cil_db *raw_db = NULL;
	struct cil_db *variant_db = NULL;
	unsigned v[8] = {0};
	char opening[48] = "";
	char closing[2] = "";
	char missing[48];
	char policy[1024];
	const char *failure_target;
	int raw_added;
	int n;
	size_t i;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	for (i = 0; i < 8 && i < size; ++i)
		v[i] = data[i];

	/*
	 * Preserve the reference target's exact bytes-to-API mapping. Defer
	 * compilation until the independent verification variant has run.
	 */
	init_db(&raw_db);
	raw_added = cil_add_file(raw_db, "fuzz", data, size) == SEPOL_OK;

	/*
	 * A surviving classpermission refers to one declared in an optional
	 * block. An unresolved type reference can remove that block after the
	 * classpermission reference has been resolved. The input controls the
	 * identifiers, nesting, and whether the optional fails.
	 */
	if (v[4] & 1) {
		snprintf(opening, sizeof(opening), "(optional kept_%u ", v[0]);
		strcpy(closing, ")");
	}
	snprintf(missing, sizeof(missing), "missing_%u", v[5]);
	failure_target = (v[6] & 1) ? "live_t" : missing;

	n = snprintf(policy, sizeof(policy),
		     "(class file (read))"
		     "(classorder (file))"
		     "(type live_t)"
		     "%s"
		     "(classpermission keep_%u)"
		     "(classpermissionset keep_%u (gone_%u))"
		     "(optional doomed_%u"
		     " (classpermission gone_%u)"
		     " (classpermissionset gone_%u (file (read)))"
		     " (allow %s live_t (file (read)))"
		     ")"
		     "%s",
		     opening, v[1], v[1], v[2], v[3],
		     v[2], v[2], failure_target, closing);

	if (n > 0 && (size_t)n < sizeof(policy)) {
		init_db(&variant_db);
		if (cil_add_file(variant_db, "verification-variant",
				 (const uint8_t *)policy, (size_t)n) == SEPOL_OK)
			(void)cil_compile(variant_db);
		cil_db_destroy(&variant_db);
	}

	if (raw_added)
		(void)cil_compile(raw_db);
	cil_db_destroy(&raw_db);
	return 0;
}