#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* H5: aliased classperms ownership.
 * Route-in divergence: before the anchored cil_compile on the raw PoC bytes,
 * drive the SAME fuzz bytes through a second, independently-built cil_db whose
 * CIL text defines a map class, a classpermission(set), and a classmapping that
 * all reference the SAME (class (perm)) expression -- so the classperms list is
 * shared/aliased.  Destroying one owner (cil_destroy_classmapping /
 * cil_destroy_classperms_list) during build/resolve/reset can leave a surviving
 * perm/classpermission pointing at freed memory, which cil_pre_verify then reads.
 * The fuzzer owns the shared class/perm identifiers, carved from the input. */

static void init_db(struct cil_db *db)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);     /* allow duplicate/alias decls -> teardown paths */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

/* Build a CIL scaffold that aliases one (class (perm)) expression across a
 * classmapping, a classpermission(set) and a map class.  Identifiers are carved
 * from the fuzz bytes so libFuzzer can vary which names collide/alias. */
static void run_alias_scaffold(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;

	if (size < 4)
		return;

	/* Carve two short identifier fragments from the fuzz bytes; keep them
	 * to a safe charset so the parser reaches semantic analysis, but let the
	 * fuzzer control the exact (possibly colliding) names. */
	char idA[9];
	char idB[9];
	size_t i;
	for (i = 0; i < 8 && i < size; i++) {
		unsigned c = data[i] & 0x0f;
		idA[i] = (char)('a' + c);
	}
	idA[i] = '\0';
	if (i < 2) { idA[0] = 'a'; idA[1] = 'b'; idA[2] = '\0'; }

	for (i = 0; i < 8 && (i + 8) < size; i++) {
		unsigned c = (data[(i + 8) % size]) & 0x0f;
		idB[i] = (char)('a' + c);
	}
	idB[i] = '\0';
	if (i < 2) { idB[0] = 'c'; idB[1] = 'd'; idB[2] = '\0'; }

	/* Emit fixed header bytes (the dialect the library must parse) with the
	 * carved identifiers spliced into the fields that matter: the class/perm
	 * referenced by the classmapping, the classpermissionset, and the map
	 * class map-perm all point at the same (CLS (P)) expression. */
	char buf[1024];
	int n = snprintf(buf, sizeof(buf),
		"(class CLS (P))\n"
		"(classorder (CLS))\n"
		"(classmap MC (MP))\n"
		"(classmapping MC MP (CLS (P)))\n"
		"(classpermission %s)\n"
		"(classpermissionset %s (CLS (P)))\n"
		"(classmapping MC MP %s)\n"       /* alias: reuse classpermission */
		"(classmapping MC MP (CLS (%s)))\n", /* second mapping, possibly dup perm */
		idA, idA, idA, idB);

	if (n <= 0 || (size_t)n >= sizeof(buf))
		return;

	cil_db_init(&db);
	if (db == NULL)
		return;
	init_db(db);

	if (cil_add_file(db, "alias", (const uint8_t *)buf, (size_t)n) == SEPOL_OK) {
		/* Drive the shared/aliased classperms state through the full
		 * compile pipeline (build_ast -> resolve -> post_process ->
		 * pre_verify), the same chain that reaches __cil_verify_classperms
		 * via the classmapping-destroy teardown. */
		if (cil_compile(db) == SEPOL_OK) {
			sepol_policydb_t *pdb = NULL;
			/* A different route-in: cil_build_policydb exercises the
			 * binary-create walk over the same resolved (possibly
			 * aliased) class/perm structures. */
			if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
				sepol_policydb_free(pdb);
			}
		}
	}

	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	/* ---- New route: aliased-classperms scaffold driven by the SAME bytes ---- */
	run_alias_scaffold(data, size);

	/* ---- Anchor: reference harness byte-to-API mapping, VERBATIM ---- */
	enum cil_log_level log_level = CIL_ERR;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	int target = SEPOL_TARGET_SELINUX;
	int disable_dontaudit = 0;
	int multiple_decls = 0;
	int disable_neverallow = 0;
	int preserve_tunables = 0;
	int policyvers = POLICYDB_VERSION_MAX;
	int mls = -1;
	int attrs_expand_generated = 0;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_set_log_level(log_level);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, policyvers);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);

	if (sepol_policydb_write(pdb, pf) != 0)
		goto exit;
exit:
	if (dev_null != NULL)
		fclose(dev_null);

	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}