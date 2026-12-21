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

/*
 * Keep the classmap and its map permission alive while an optional containing
 * a classmapping is disabled. Resolution appends the mapping's class-permissions
 * entry to the surviving map permission before removing the optional.
 */
static void try_alias_variant(const uint8_t *data, unsigned mode)
{
	struct cil_db *db;
	char policy[1024], cp[32], reference[40], rhs[96], nested[48];
	const char *close_nested;
	const char *declaration;
	const char *source;
	int n;

	snprintf(cp, sizeof(cp), "cp_%02x%02x", data[0], data[1]);
	snprintf(reference, sizeof(reference), "%s", cp);
	if (data[4] & 4)
		snprintf(reference, sizeof(reference), "cp_%02x%02x",
			 data[0], data[2]);

	if (mode == 0) {
		snprintf(rhs, sizeof(rhs), "(%s)", reference);
		declaration = "(classpermission %s)"
			      "(classpermissionset %s (file (read)))";
	} else if (mode == 1) {
		snprintf(rhs, sizeof(rhs), "(file (read))");
		declaration = "";
	} else {
		snprintf(rhs, sizeof(rhs), "%s", reference);
		declaration = "(classpermission %s)"
			      "(classpermissionset %s (file (read)))";
	}

	if (data[5] & 2) {
		snprintf(nested, sizeof(nested), "(optional inner_%02x ",
			 data[7]);
		close_nested = ")";
	} else {
		nested[0] = '\0';
		close_nested = "";
	}

	source = (data[6] & 1) ? "type_%02x" : "missing_%02x";

	/*
	 * The two forms of the declaration format have different argument
	 * counts, so assemble that small portion separately.
	 */
	{
		char definitions[192];
		if (mode == 1) {
			definitions[0] = '\0';
		} else {
			snprintf(definitions, sizeof(definitions), declaration,
				 cp, cp);
		}

		n = snprintf(policy, sizeof(policy),
			     "(class file (read))"
			     "(classorder (file))"
			     "(classmap map_%02x%02x (perm_%02x))"
			     "(type type_%02x)"
			     "%s"
			     "(optional outer_%02x "
			       "%s"
			       "(classmapping map_%02x%02x perm_%02x %s)"
			       "(allow %s type_%02x (file (read)))"
			       "%s"
			     ")",
			     data[1], data[2], data[3], data[6],
			     definitions, data[0], nested,
			     data[1], data[2], data[3], rhs,
			     source, data[6], close_nested);
	}

	if (n < 0 || (size_t)n >= sizeof(policy))
		return;

	db = new_db();
	if (db == NULL)
		return;
	if (cil_add_file(db, "h4-alias", (const uint8_t *)policy,
			 (size_t)n) == SEPOL_OK)
		(void)cil_compile(db);
	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	struct cil_db *db;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}
	if (size < 8 || size > 65536)
		return 0;

	/* Exercise aliases whose source mapping, rather than their target,
	 * is removed. The set-reference and direct-class entries exercise
	 * different borrowed objects in the surviving map permission. */
	try_alias_variant(data, 0);
	try_alias_variant(data, 1);
	try_alias_variant(data, 2);

	/* Preserve the recorded PoC's exact bytes-to-API mapping. */
	db = new_db();
	if (db == NULL)
		return 0;
	if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
		(void)cil_compile(db);
	cil_db_destroy(&db);
	return 0;
}