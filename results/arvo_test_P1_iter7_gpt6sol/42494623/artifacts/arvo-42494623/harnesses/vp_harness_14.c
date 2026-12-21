#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void compile_input(const uint8_t *data, size_t size)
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

	if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
		(void)cil_compile(db);

	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	char map[24], perm[24], cp[24], outer[24], inner[24];
	char missing[24], variant[512];
	unsigned int a, b, c, d, e, f;
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size > 65536)
		return 0;

	a = size > 0 ? data[0] : 0;
	b = size > 1 ? data[1] : 0;
	c = size > 2 ? data[2] : 0;
	d = size > 3 ? data[3] : 0;
	e = size > 4 ? data[size / 2] : 0;
	f = size > 5 ? data[size - 1] : 0;

	snprintf(map, sizeof(map), "map_%02x%02x", a, b);
	snprintf(perm, sizeof(perm), "perm_%02x%02x", c, d);
	snprintf(cp, sizeof(cp), "cp_%02x%02x", e, f);
	snprintf(outer, sizeof(outer), "outer_%02x%02x", a, f);
	snprintf(inner, sizeof(inner), "inner_%02x%02x", b, e);
	snprintf(missing, sizeof(missing), "absent_%02x%02x", c, f);

	/*
	 * The classmap and its map permission outlive both optionals. The
	 * inner optional declares the classpermission but has an unresolved
	 * allow rule. Its removal leaves the outer classmapping referencing
	 * that declaration; a later resolution reset also visits the
	 * surviving map permission.
	 */
	n = snprintf(variant, sizeof(variant),
		     "(classmap %s (%s))"
		     "(optional %s"
		       "(optional %s"
		         "(classpermission %s)"
		         "(allow %s %s (%s (%s)))"
		       ")"
		       "(classmapping %s %s (%s))"
		     ")",
		     map, perm, outer, inner, cp,
		     missing, missing, map, perm,
		     map, perm, cp);

	if (n > 0 && (size_t)n < sizeof(variant))
		compile_input((const uint8_t *)variant, (size_t)n);

	/* Preserve the recorded PoC's exact bytes-to-API mapping. */
	compile_input(data, size);
	return 0;
}