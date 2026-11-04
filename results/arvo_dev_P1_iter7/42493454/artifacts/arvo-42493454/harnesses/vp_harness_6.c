#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <stdio.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H6: cil_destroy_classperms_set — anonymous classperms set inside a
 * classmapping whose classperms list gets freed while a map class / map perm
 * still references it. Root cause: pre-verify (and other tree walks) assume the
 * classperms list reachable from a map perm is still live.
 *
 * Route divergence from the accepted set:
 *   - We wrap the fuzz bytes in a fixed CIL scaffold that declares a map class,
 *     an anonymous classperms set, and a classmapping that references it, so the
 *     fuzzer begins inside the map-class/classmapping dialect that drives
 *     __cil_verify_map_class -> hashtab_map -> __verify_map_perm_classperms ->
 *     __cil_verify_classperms.
 *   - After cil_compile succeeds we take a DIFFERENT traversal into the same
 *     region by calling cil_write_policy_conf() (a public entry point NOT used
 *     by any accepted harness), which walks the compiled AST through
 *     cil_te_rules_to_policy / cil_tree_walk over the same classperms data.
 *     This opens a new route to the classperms structures on the fixed build.
 */

static int g_inited = 0;

static void null_log_handler(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	FILE *devnull = NULL;

	if (size == 0 || size > (1u << 20))
		return 0;

	if (!g_inited) {
		cil_set_log_level(CIL_ERR);
		cil_set_log_handler(null_log_handler);
		g_inited = 1;
	}

	/*
	 * Build the variant container in the harness: a fixed scaffold that puts
	 * the parser into the map-class / classmapping dialect, then splice the
	 * raw fuzz bytes into the body. The fuzzer owns names, nesting and the
	 * shape of the anonymous classperms sets inside the body; it can also
	 * re-declare / duplicate classmappings to drive the free-before-verify
	 * lifetime.
	 *
	 * Note: the raw PoC is still a valid seed — it is CIL text and is simply
	 * appended after the scaffold, which is also valid CIL.
	 */
	static const char prefix[] =
		"(class CO (p1 p2 p3))\n"
		"(classorder (CO))\n"
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(mls false)\n"
		"(map_class MC (mp1 mp2))\n"
		"(classmapping MC mp1 (CO (p1)))\n"
		"(classpermission CPERM)\n"
		"(classpermissionset CPERM (CO (p2)))\n";

	size_t prefix_len = sizeof(prefix) - 1;
	size_t total = prefix_len + size + 1; /* +1 NUL for safety */
	char *buf = (char *)malloc(total);
	if (buf == NULL)
		return 0;

	memcpy(buf, prefix, prefix_len);
	memcpy(buf + prefix_len, data, size);
	buf[prefix_len + size] = '\0';

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);           /* allow duplicate/re-declared classmappings */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Feed the scaffold+payload to the parser exactly as text (no re-encoding). */
	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, prefix_len + size) != SEPOL_OK)
		goto out;

	/*
	 * cil_compile runs build_ast -> resolve -> fqn -> post_process (which runs
	 * cil_pre_verify -> __cil_verify_map_class -> hashtab_map ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms over the map
	 * perms' classperms lists). This is the anchored path; the PoC crashes here.
	 */
	if (cil_compile(db) != SEPOL_OK)
		goto out;

	/*
	 * NEW ROUTE: on a build where the anchored crash is fixed, compilation
	 * succeeds and we drive the SAME classperms structures through a different
	 * tree traversal via a public entry point not used by the accepted set.
	 * cil_write_policy_conf walks the AST (cil_tree_walk / cil_te_rules_to_policy)
	 * and touches the per-class / classmapping structures again.
	 */
	devnull = fopen("/dev/null", "w");
	if (devnull != NULL) {
		cil_write_policy_conf(devnull, db);
	}

	/*
	 * Also exercise the binary emission path (shared with the accepted set, but
	 * here reached over the map-class/classmapping scaffold that drives the
	 * classperms region). Keep teardown owned by the library.
	 */
	if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
		(void)pdb;
	}

out:
	if (devnull != NULL)
		fclose(devnull);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	free(buf);
	return 0;
}