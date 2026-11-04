#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* cil_write_policy_conf is declared in sepol/cil/cil.h with signature:
 *   void cil_write_policy_conf(FILE *out, struct cil_db *db);
 * No accepted harness calls it. It drives the resolved AST through
 * cil_tree_walk -> cil_te_rules_to_policy, a different walk callback than
 * __cil_pre_verify_helper, reading classperms of the same resolved items.
 */

/* A minimal valid-ish CIL base needed to make cil_compile succeed so that
 * the policy.conf output walk actually runs. We splice the fuzz bytes into
 * an optional + classmap/classmapping region so the fuzzer can explore the
 * disabled-optional / stale-classperms root cause on the OUTPUT route. */
static const char g_prefix[] =
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(type T)\n"
	"(roletype R T)\n"
	"(role R)\n"
	"(user U)\n"
	"(userrole U R)\n"
	"(userlevel U (SENS))\n"
	"(userrange U ((SENS)(SENS)))\n"
	"(sensitivity SENS)\n"
	"(sensitivityorder (SENS))\n"
	"(category CAT)\n"
	"(categoryorder (CAT))\n"
	"(sensitivitycategory SENS (CAT))\n"
	"(class CLS (perm1 perm2))\n"
	"(classorder (CLS))\n"
	"(sidcontext SID (U R T ((SENS)(SENS))))\n"
	"(classmap CM (mperm))\n";

static int g_init;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	FILE *dev_null = NULL;
	char *buf = NULL;
	size_t prefix_len = sizeof(g_prefix) - 1;
	size_t total;

	if (!g_init) {
		cil_set_log_level(CIL_ERR);
		g_init = 1;
	}

	/* Carve: the whole fuzz payload becomes the body that follows our fixed
	 * header. We append a second valid classmapping so pre_verify can see a
	 * non-NULL list (H3 shape), then let the fuzz bytes own the optional. */
	static const char g_suffix[] =
		"\n"
		"(classmapping CM mperm (CLS (perm1)))\n";
	size_t suffix_len = sizeof(g_suffix) - 1;

	total = prefix_len + size + suffix_len;
	buf = (char *)malloc(total + 1);
	if (!buf)
		return 0;

	memcpy(buf, g_prefix, prefix_len);
	if (size)
		memcpy(buf + prefix_len, data, size);
	memcpy(buf + prefix_len + size, g_suffix, suffix_len);
	buf[total] = '\0';

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* different option than accepted set default */
	cil_set_disable_neverallow(db, 1);    /* allow more policies to compile */
	cil_set_preserve_tunables(db, 1);
	cil_set_mls(db, 1);                   /* force MLS so prefix's SENS/CAT needed */
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const char *)buf, total) != SEPOL_OK)
		goto exit;

	/* cil_compile runs cil_resolve_ast (which disables failing optionals and
	 * re-resolves with a reset -- the root-cause trigger) and cil_post_process.
	 * If compile fails (e.g. pre_verify hits the dangling list), we're done. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: drive the resolved AST through the policy.conf writer, which
	 * walks the tree with cil_te_rules_to_policy and reads classperms of the
	 * same resolved map-class / classmapping items. This is cil_tree_walk via
	 * a different callback than __cil_pre_verify_helper -- a route no accepted
	 * harness takes. If a stale classperms list survived a disabled optional
	 * and compile still succeeded, this output walk dereferences it. */
	dev_null = fopen("/dev/null", "w");
	if (dev_null != NULL) {
		cil_write_policy_conf(dev_null, db);
		fclose(dev_null);
		dev_null = NULL;
	}

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	free(buf);
	return 0;
}