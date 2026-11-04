#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H5: drive the input through cil_compile's post-process / verification walk
 * (cil_post_process -> __cil_verify_* over the AST), which reaches
 * __cil_verify_classpermission reading cp->classperms of a classpermission
 * datum that may have been freed when an enclosing optional was disabled.
 *
 * Route distinction: we build a CIL container in the harness that places a
 * classpermission + classmap inside optional blocks (the disabled-optional
 * condition), splice the fuzzed bytes into the body, and then call the full
 * compile pipeline followed by a re-entrant cil_build_policydb on the same db
 * (a call order / mode no accepted harness uses), so on the fixed build the
 * verification and policydb-build paths get explored from the fuzzed state.
 */

/* Fixed CIL skeleton that steers the parser into the optional/classpermission
 * dialect where the stale-classpermission condition lives. The fuzzed bytes
 * are spliced into the optional body so mutations vary the referenced names
 * and nesting while keeping the branch anchored. */
static const char PREFIX[] =
	"(class CLASS (PERM))\n"
	"(classorder (CLASS))\n"
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(user U)(role R)(type T)\n"
	"(category C)(categoryorder (C))\n"
	"(sensitivity S)(sensitivityorder (S))\n"
	"(sensitivitycategory S (C))\n"
	"(allow T self (CLASS (PERM)))\n"
	"(roletype R T)(userrole U R)\n"
	"(userlevel U (S))(userrange U ((S)(S (C))))\n"
	"(sidcontext SID (U R T ((S)(S (C)))))\n"
	"(optional OPT_A\n"
	"  (optional OPT_B\n"
	"    (classpermission CP_ANON)\n"
	"    (classmap CMAP (MP))\n"
	"    (classmapping CMAP MP (CLASS (PERM)))\n";

static const char SUFFIX[] =
	"  )\n"
	")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	sepol_policydb_t *pdb2 = NULL;
	char *buf = NULL;
	size_t total;

	cil_set_log_level(CIL_ERR);

	/* Carve: use the whole fuzzed payload as the optional body text, wrapped
	 * in the fixed dialect skeleton. No length prefix, no re-encoding: the
	 * raw bytes go straight into the CIL source between prefix and suffix. */
	total = (sizeof(PREFIX) - 1) + size + (sizeof(SUFFIX) - 1);
	buf = (char *)malloc(total + 1);
	if (buf == NULL)
		return 0;

	memcpy(buf, PREFIX, sizeof(PREFIX) - 1);
	if (size > 0)
		memcpy(buf + (sizeof(PREFIX) - 1), data, size);
	memcpy(buf + (sizeof(PREFIX) - 1) + size, SUFFIX, sizeof(SUFFIX) - 1);
	buf[total] = '\0';

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, 1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, total) != SEPOL_OK)
		goto exit;

	/* cil_compile runs: build_ast -> resolve_ast (which may disable optionals
	 * and call cil_reset_ast) -> fqn_qualify -> cil_post_process. The
	 * post-process stage walks the AST and reaches __cil_verify_classpermission
	 * over any surviving classpermission node. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* New route: drive the compiled db through policydb build twice on the same
	 * db object (re-entrant use). If verification / post-process left any
	 * dangling classpermission reference, the second build walk over the same
	 * nodes re-exercises it. This call order is not used by the accepted set. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb2) == SEPOL_OK) {
		sepol_policydb_free(pdb2);
		pdb2 = NULL;
	}

	(void)sepol_policydb_optimize(pdb);

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policydb_free(pdb2);
	free(buf);
	return 0;
}