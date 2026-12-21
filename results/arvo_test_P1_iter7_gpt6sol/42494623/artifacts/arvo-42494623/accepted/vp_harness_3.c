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
	static FILE *sink;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	char stable[2048];
	char variant[2048];
	char mapping[160];
	char bad_reference[160];
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		sink = fopen("/dev/null", "w");
		initialized = 1;
	}

	if (size < 10 || size > 32768)
		return 0;

	/*
	 * A valid map-permission policy exercises policydb construction and
	 * serialization before the input that can disable an optional. Encoding
	 * each byte as two hex digits preserves its entire range in CIL names.
	 */
	n = snprintf(stable, sizeof(stable),
		     "(class file (read write))"
		     "(classorder (file))"
		     "(sid kernel)(sidorder (kernel))"
		     "(classmap map%02x (perm%02x))"
		     "(classmapping map%02x perm%02x (file (read)))"
		     "(type type%02x)(role role%02x)(user user%02x)"
		     "(userrole user%02x role%02x)"
		     "(roletype role%02x type%02x)"
		     "(sensitivity s0)(sensitivityorder (s0))"
		     "(level l0 (s0))(levelrange lr (l0 l0))"
		     "(userlevel user%02x l0)(userrange user%02x lr)"
		     "(context ctx (user%02x role%02x type%02x (l0 l0)))"
		     "(sidcontext kernel ctx)",
		     data[1], data[2], data[1], data[2],
		     data[3], data[4], data[5],
		     data[5], data[4], data[4], data[3],
		     data[5], data[5], data[5], data[4], data[3]);
	if (n > 0 && (size_t)n < sizeof(stable)) {
		init_db(&db);
		if (db != NULL) {
			if (cil_add_file(db, "stable-map",
					 (const uint8_t *)stable, (size_t)n) == SEPOL_OK &&
			    cil_compile(db) == SEPOL_OK &&
			    cil_build_policydb(db, &pdb) == SEPOL_OK &&
			    pdb != NULL &&
			    sepol_policydb_optimize(pdb) == SEPOL_OK &&
			    sink != NULL &&
			    sepol_policy_file_create(&pf) == 0) {
				sepol_policy_file_set_fp(pf, sink);
				(void)sepol_policydb_write(pdb, pf);
			}
			cil_db_destroy(&db);
		}
		sepol_policy_file_free(pf);
		sepol_policydb_free(pdb);
		pf = NULL;
		pdb = NULL;
	}

	/*
	 * The classmap and its map permission outlive the optional. Resolution
	 * can append the mapping's entries to that permission before the
	 * unresolved allow rule causes the optional to be removed.
	 */
	n = snprintf(mapping, sizeof(mapping),
		     "(classmapping map%02x perm%02x (cp%02x))",
		     data[1], data[2], data[6]);
	if (n <= 0 || (size_t)n >= sizeof(mapping))
		goto anchor;

	n = snprintf(bad_reference, sizeof(bad_reference),
		     "(allow missing%02x missing%02x (file (read)))",
		     data[7], data[8]);
	if (n <= 0 || (size_t)n >= sizeof(bad_reference))
		goto anchor;

	n = snprintf(variant, sizeof(variant),
		     "(class file (read write))"
		     "(classorder (file))"
		     "(sid kernel)(sidorder (kernel))"
		     "(classmap map%02x (perm%02x))"
		     "%s"
		     "(optional outer%02x"
		       "(optional inner%02x"
		         "(classpermission cp%02x)"
		         "(classpermissionset cp%02x (file (read)))"
		       ")"
		       "%s"
		       "%s"
		     ")",
		     data[1], data[2],
		     (data[0] & 1) ? mapping : "",
		     data[3], data[4], data[6], data[6],
		     (data[0] & 1) ? "" : mapping,
		     (data[9] & 1) ? "" : bad_reference);
	if (n > 0 && (size_t)n < sizeof(variant)) {
		init_db(&db);
		if (db != NULL) {
			if (cil_add_file(db, "optional-map",
					 (const uint8_t *)variant, (size_t)n) == SEPOL_OK)
				(void)cil_compile(db);
			cil_db_destroy(&db);
		}
	}

anchor:
	/* Preserve the reference target's exact bytes-to-API mapping for the
	 * recorded PoC; no header, length prefix, or transformation is applied. */
	init_db(&db);
	if (db != NULL) {
		if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
			(void)cil_compile(db);
		cil_db_destroy(&db);
	}
	return 0;
}