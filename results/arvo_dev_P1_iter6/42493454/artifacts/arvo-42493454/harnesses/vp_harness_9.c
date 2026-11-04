#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* cil_write_policy_conf is a public CIL entry point declared in cil.h.
 * Prototype (from libsepol/cil/src/cil_policy.c / public header):
 *   int cil_write_policy_conf(FILE *out, struct cil_db *db);
 * Declare it defensively in case the installed header variant differs. */
extern int cil_write_policy_conf(FILE *out, struct cil_db *db);

/*
 * H6 route: drive the fuzzed CIL text through cil_compile, then feed the
 * resolved AST into cil_write_policy_conf(), which walks the tree via
 * cil_block_te_rules_to_policy -> cil_tree_walk and prints classperms for
 * avrules referencing a map class / classpermission. If a classpermissionset
 * or classmapping lived inside a disabled optional and its list items were
 * freed but the map-perm/classpermission list was never cleared, this output
 * path reads the stale items -- the same root cause as the verify path, but
 * reached through a public entry point no accepted harness calls.
 *
 * We prepend a small fixed scaffold that:
 *   - declares a class/perm and a map class OUTSIDE any optional,
 *   - puts a classmapping / classpermissionset INSIDE an optional that can be
 *     disabled by an unresolvable reference,
 *   - emits an allow rule referencing the map class so the policy.conf writer
 *     has something to print.
 * The fuzz bytes are spliced in verbatim after the scaffold so the recorded
 * PoC (which already builds this shape) remains a valid seed and mutations
 * explore around it.
 */

static const char scaffold[] =
"(class CL (PERM))\n"
"(classorder (CL))\n"
"(sid SID)\n"
"(sidorder (SID))\n"
"(user u)\n"
"(role r)\n"
"(type t)\n"
"(category c0)\n"
"(categoryorder (c0))\n"
"(sensitivity s0)\n"
"(sensitivityorder (s0))\n"
"(sensitivitycategory s0 (c0))\n"
"(allow t self (CL (PERM)))\n"
"(roletype r t)\n"
"(userrole u r)\n"
"(userlevel u (s0 (c0)))\n"
"(userrange u ((s0 (c0)) (s0 (c0))))\n"
"(map_class MCL (MP))\n"
"(classmap MCM (MMP))\n"
"(optional o1\n"
"  (classmapping MCM MMP (CL (PERM)))\n"
"  (classmapping MCM MMP (MCL (MP)))\n"
"  (classpermission cps)\n"
"  (classpermissionset cps (CL (PERM)))\n"
"  (allow t self (MCL (MP)))\n"
"  (allow t self cps)\n"
"  (type UNDECLARED_FORCE_DISABLE_optional_ref_to_missing)\n"
"  (allow t UNDECLARED_FORCE_DISABLE_optional_ref_to_missing (CL (PERM)))\n"
")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	FILE *dev_null = NULL;
	char *buf = NULL;
	size_t scaf_len = sizeof(scaffold) - 1;
	size_t total;

	cil_set_log_level(CIL_ERR);

	/* Build the combined input: scaffold first (puts us in the right CIL
	 * dialect / branch), then the fuzzed bytes verbatim so the PoC is a
	 * valid seed and mutations vary the input. No re-encoding. */
	total = scaf_len + size;
	buf = (char *)malloc(total + 1);
	if (buf == NULL)
		return 0;
	memcpy(buf, scaffold, scaf_len);
	if (size > 0)
		memcpy(buf + scaf_len, data, size);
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

	/* cil_compile runs build_ast -> resolve_ast (may disable the optional
	 * and reset, freeing classmapping/classpermissionset list items) ->
	 * post_process (pre_verify is the PoC's crash site). If compile fails
	 * we still bail, but if it succeeds the resolved AST may hold stale
	 * classperms list items. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: policy.conf output walks the AST and prints classperms
	 * of avrules referencing the map class / classpermission. Open
	 * /dev/null for the FILE so we do real formatting work. */
	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	cil_write_policy_conf(dev_null, db);

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	free(buf);
	return 0;
}