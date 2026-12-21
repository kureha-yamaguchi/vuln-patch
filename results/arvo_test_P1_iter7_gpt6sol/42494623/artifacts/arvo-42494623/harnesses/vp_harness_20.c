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
	struct cil_db *probe = NULL;
	struct cil_db *anchor = NULL;
	char policy[1024];
	char map[24], perm[24], cp[24], optional[24], missing[32];
	const char *map_ref, *perm_ref, *cp_ref;
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}
	if (size < 16)
		return 0;

	/*
	 * Resolve a mapping inside an optional while its classmap and
	 * classpermission remain outside. If resolution disables the optional
	 * after creating the map-permission alias, the alias can retain the
	 * destroyed mapping's class-permissions entry.
	 */
	snprintf(map, sizeof(map), "h4m%02x%02x", data[0], data[1]);
	snprintf(perm, sizeof(perm), "h4p%02x%02x", data[2], data[3]);
	snprintf(cp, sizeof(cp), "h4c%02x%02x", data[4], data[5]);
	snprintf(optional, sizeof(optional), "h4o%02x%02x", data[6], data[7]);
	snprintf(missing, sizeof(missing), "h4missing%02x%02x",
		 data[8], data[9]);

	cp_ref = (data[10] & 3) == 0 ? cp : missing;
	map_ref = (data[12] & 3) == 1 ? missing : map;
	perm_ref = (data[13] & 3) == 1 ? missing : perm;

	n = snprintf(policy, sizeof(policy),
		     "(class file (read))"
		     "(classorder (file))"
		     "(classmap %s (%s))"
		     "(classpermission %s)"
		     "(classpermissionset %s (file (read)))"
		     "(optional %s"
		     " (classmapping %s %s (%s))"
		     " (allow %s %s (file (read)))"
		     ")",
		     map, perm, cp, cp, optional,
		     map_ref, perm_ref, cp_ref, missing, missing);

	if (n > 0 && (size_t)n < sizeof(policy)) {
		probe = new_db();
		if (probe != NULL) {
			if (cil_add_file(probe, "h4-alias",
					 (const uint8_t *)policy, (size_t)n) == SEPOL_OK)
				(void)cil_compile(probe);
			cil_db_destroy(&probe);
		}
	}

	/* Preserve the recorded PoC's exact bytes-to-API mapping. */
	anchor = new_db();
	if (anchor != NULL) {
		if (cil_add_file(anchor, "fuzz", data, size) == SEPOL_OK)
			(void)cil_compile(anchor);
		cil_db_destroy(&anchor);
	}
	return 0;
}