#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H6 harness: map perm whose classperms resolution is reset / re-resolved.
 *
 * Pass A (new route): the fuzz bytes are added verbatim as file "fuzz", then a
 * harness-built CIL scaffold is added as a second file. The scaffold declares
 * its own map class, a classmapping that sits inside an optional (whose class
 * and perm names are picked from fuzz-derived selector bits, so it can resolve,
 * fail, or be circular), and an optional that never resolves. A failing
 * optional is disabled, which resets the whole AST (cil_reset_class /
 * cil_reset_perm on every map class) and re-resolves it. The pre-verify walk
 * then runs __verify_map_perm_classperms over map perms whose classperms were
 * reset and rebuilt, for the PoC's map classes as well as the scaffold's.
 * If compilation succeeds, the db goes through cil_write_policy_conf and
 * cil_build_policydb.
 *
 * Pass B (anchor): the same steps as the reference harness on the raw bytes,
 * with handle_unknown set from the selector.
 */

static FILE *g_null;

static void quiet_log(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

static void setup_db(struct cil_db **db, unsigned sel, int vary)
{
	cil_db_init(db);
	cil_set_disable_dontaudit(*db, 0);
	cil_set_multiple_decls(*db, vary ? (int)(sel & 1) : 0);
	cil_set_disable_neverallow(*db, 0);
	cil_set_preserve_tunables(*db, vary ? (int)((sel >> 1) & 1) : 0);
	cil_set_mls(*db, -1);
	cil_set_target_platform(*db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(*db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(*db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	unsigned sel;
	char scaffold[1024];
	int n;

	static const char *cls_names[] = { "fzk", "fzm", "fzn", "fzundefcls" };
	static const char *perm_names[] = { "fzq", "fzr", "fza", "fzb", "all", "fzc", "fzundefperm", "fzq" };
	static const int handle_unknown_vals[] = { 0, 2, 4, 1 };

	if (!inited) {
		cil_set_log_level(CIL_ERR);
		cil_set_log_handler(quiet_log);
		g_null = fopen("/dev/null", "w");
		inited = 1;
	}

	if (size == 0)
		return 0;

	/* Selector derived from the input without consuming or re-encoding it. */
	sel = (unsigned)data[0] ^ ((unsigned)data[size / 2] << 3) ^
	      ((unsigned)data[size - 1] << 7) ^ (unsigned)size;

	/* ---------------- Pass A: reset / re-resolve route ---------------- */
	setup_db(&db, sel, 1);
	cil_set_handle_unknown(db, handle_unknown_vals[(sel >> 2) & 3]);

	n = snprintf(scaffold, sizeof(scaffold),
		"(class fzk (fzq fzr))\n"
		"(classorder (unordered fzk))\n"
		"(classmap fzm (fza fzb))\n"
		"(classmap fzn (fzc))\n"
		"(classmapping fzm fza (fzk (fzq)))\n"
		"(classmapping fzn fzc (fzm (fza)))\n"
		"(classpermission fzcp)\n"
		"(classpermissionset fzcp (fzn (fzc)))\n"
		"(optional fzo1 (classmapping fzm fzb (%s (%s))))\n"
		"(optional fzo3 (classpermissionset fzcp (%s (%s))))\n"
		"%s",
		cls_names[(sel >> 4) & 3], perm_names[(sel >> 6) & 7],
		cls_names[(sel >> 9) & 3], perm_names[(sel >> 11) & 7],
		((sel >> 14) & 1) ? "" :
		"(optional fzo2 (typeattributeset fzundefattr (fzundeftype)))\n");
	if (n <= 0 || (size_t)n >= sizeof(scaffold))
		n = 0;

	if (cil_add_file(db, "fuzz", (const char *)data, size) == SEPOL_OK &&
	    (n == 0 || cil_add_file(db, "scaffold", scaffold, (size_t)n) == SEPOL_OK)) {
		if (cil_compile(db) == SEPOL_OK) {
			if (g_null != NULL)
				cil_write_policy_conf(g_null, db);
			if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
				sepol_policydb_optimize(pdb);
			}
		}
	}
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	pdb = NULL;

	/* ---------------- Pass B: anchored reference path ---------------- */
	setup_db(&db, sel, 0);
	cil_set_handle_unknown(db, handle_unknown_vals[(sel >> 15) & 3]);

	if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	if (g_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, g_null);

	if (sepol_policydb_write(pdb, pf) != 0)
		goto exit;

exit:
	if (g_null != NULL)
		fflush(g_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}