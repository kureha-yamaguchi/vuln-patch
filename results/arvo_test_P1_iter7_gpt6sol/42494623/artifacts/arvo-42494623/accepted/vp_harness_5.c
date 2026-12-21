#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Declaration shown for the binary-policy entry point. */
int cil_binary_create_allocated_pdb(const struct cil_db *db,
                                    sepol_policydb_t *policydb);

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

/* Return whether the distinct binary-policy entry point was reached. */
static int try_binary_route(const char *cil)
{
	struct cil_db *db = new_db();
	sepol_policydb_t *pdb = NULL;
	int reached = 0;

	if (db == NULL)
		return 0;

	if (cil_add_file(db, "variant", (const uint8_t *)cil, strlen(cil)) != SEPOL_OK)
		goto out;
	if (cil_compile(db) != SEPOL_OK)
		goto out;
	if (sepol_policydb_create(&pdb) != 0)
		goto out;

	reached = 1;
	(void)cil_binary_create_allocated_pdb(db, pdb);

out:
	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
	return reached;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	struct cil_db *db;
	char variant[2048];
	char fallback[1536];
	char cp[24], held[24], missing[24];
	char failing_rule[128];
	char inside[128], outside[160];
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}
	if (size < 6 || size > (1U << 20))
		return 0;

	/*
	 * The byte selects whether the unresolved reference removes the
	 * optional containing the referenced classpermission or a separate
	 * optional. The other bytes control declaration and lookup names.
	 */
	snprintf(cp, sizeof(cp), "cp_%02x%02x", data[1], data[2]);
	snprintf(held, sizeof(held), "held_%02x", data[3]);
	snprintf(missing, sizeof(missing), "missing_%02x%02x",
	         data[4], data[5]);
	snprintf(failing_rule, sizeof(failing_rule),
	         "(allow %s t (file (read)))", missing);

	if (data[0] & 1) {
		snprintf(inside, sizeof(inside), "%s", failing_rule);
		outside[0] = '\0';
	} else {
		inside[0] = '\0';
		snprintf(outside, sizeof(outside),
		         "(optional optional_bad %s)", failing_rule);
	}

	n = snprintf(variant, sizeof(variant),
		"(class file (read write))"
		"(classorder (file))"
		"(sid kernel)(sidorder (kernel))"
		"(sensitivity s0)(sensitivityorder (s0))"
		"(level l0 (s0))(levelrange lr0 (l0 l0))"
		"(user u)(role r)(type t)"
		"(userrole u r)(roletype r t)"
		"(userlevel u l0)(userrange u lr0)"
		"(context ctx (u r t lr0))(sidcontext kernel ctx)"
		"(optional optional_cp"
		  "(classpermission %s)"
		  "(classpermissionset %s (file (read)))"
		  "%s)"
		"(classpermission %s)"
		"(classpermissionset %s (%s))"
		"(allow t t (%s))"
		"%s",
		cp, cp, inside, held, held, cp, held, outside);

	if (n > 0 && (size_t)n < sizeof(variant) &&
	    !try_binary_route(variant)) {
		/* Keep the new entry point reachable if this variant is rejected. */
		n = snprintf(fallback, sizeof(fallback),
			"(class file (read write))"
			"(classorder (file))"
			"(sid kernel)(sidorder (kernel))"
			"(sensitivity s0)(sensitivityorder (s0))"
			"(level l0 (s0))(levelrange lr0 (l0 l0))"
			"(user u)(role r)(type t)"
			"(userrole u r)(roletype r t)"
			"(userlevel u l0)(userrange u lr0)"
			"(context ctx (u r t lr0))(sidcontext kernel ctx)"
			"(classpermission %s)"
			"(classpermissionset %s (file (read)))"
			"(allow t t (%s))",
			held, held, held);
		if (n > 0 && (size_t)n < sizeof(fallback))
			(void)try_binary_route(fallback);
	}

	/* Preserve the recorded PoC's exact bytes-to-API mapping. */
	db = new_db();
	if (db == NULL)
		return 0;
	if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
		(void)cil_compile(db);
	cil_db_destroy(&db);
	return 0;
}