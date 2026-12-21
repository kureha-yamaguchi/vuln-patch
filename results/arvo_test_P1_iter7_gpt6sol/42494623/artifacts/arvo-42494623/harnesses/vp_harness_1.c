#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void compile_input(const uint8_t *bytes, size_t length)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", bytes, length) == SEPOL_OK)
		(void)cil_compile(db);

	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	char map[16], perm[16], cp_a[16], cp_b[16];
	char outer[16], inner[16], missing[24];
	char policy[768];
	const char *target;
	int length;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size < 8 || size > 16384)
		return 0;

	/* Encode whole fuzz-controlled bytes as valid CIL identifier suffixes. */
	snprintf(map, sizeof(map), "map%02x", data[1]);
	snprintf(perm, sizeof(perm), "perm%02x", data[2]);
	snprintf(cp_a, sizeof(cp_a), "cp%02x%02x", data[3], data[4]);
	snprintf(cp_b, sizeof(cp_b), "alt%02x%02x", data[4], data[5]);
	snprintf(outer, sizeof(outer), "outer%02x", data[5]);
	snprintf(inner, sizeof(inner), "inner%02x", data[6]);
	snprintf(missing, sizeof(missing), "missing%02x%02x",
		 data[6], data[7]);
	target = (data[0] & 1) ? cp_b : cp_a;

	/*
	 * The map permission and its mapping precede the nested optionals.
	 * If an optional is removed, reset encounters the surviving map
	 * permission before it encounters the classmapping node.
	 */
	if (data[0] & 2) {
		length = snprintf(policy, sizeof(policy),
			"(classmap %s (%s))\n"
			"(classmapping %s %s (%s))\n"
			"(optional %s "
			  "(optional %s "
			    "(classpermission %s)"
			    "(classpermission %s))"
			  "(allow %s %s (%s (%s))))\n",
			map, perm, map, perm, target, outer, inner,
			cp_a, cp_b, missing, missing, map, perm);
	} else {
		length = snprintf(policy, sizeof(policy),
			"(classmap %s (%s))\n"
			"(classmapping %s %s (%s))\n"
			"(optional %s "
			  "(optional %s "
			    "(classpermission %s)"
			    "(classpermission %s)"
			    "(allow %s %s (%s (%s)))))\n",
			map, perm, map, perm, target, outer, inner,
			cp_a, cp_b, missing, missing, map, perm);
	}

	if (length > 0 && (size_t)length < sizeof(policy))
		compile_input((const uint8_t *)policy, (size_t)length);

	/* Preserve the reference target's unmodified bytes-to-API mapping. */
	compile_input(data, size);
	return 0;
}