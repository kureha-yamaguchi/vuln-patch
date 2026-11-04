/*
# H5: cil_destroy_classperms_list — aliased classperms ownership.
#
# Root cause: the pre-verify tree walk assumes a map class's / classpermission's
# classperms lists are still live during verification. A classperms list that is
# aliased between a classmapping and a surviving map perm / classpermissionset
# leaves a dangling pointer after cil_destroy_classperms_list frees it.
#
# This harness opens a NEW ROUTE into the region: instead of driving the parsed
# CIL only through cil_compile() -> cil_post_process() (as the reference harness
# and prior harnesses do), it reaches the same pre_verify walk AND additionally
# drives the compiled database through cil_write_policy_conf() via the public API
# so that cil_te_rules_to_policy / cil_tree_walk and the class-expansion paths
# (cil_expand_class) are exercised on the same aliased classperms state.
#
# The fuzzer owns all the class / perm / classpermission / classmapping
# identifiers so it can construct aliasing shapes freely around the anchor
# template the recorded PoC lives in.
*/
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0)
		return 0;

	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	FILE *dev_null = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/*
	 * Keep the recorded-PoC bytes-to-API mapping: the fuzz bytes are fed as a
	 * CIL text buffer directly to cil_add_file, exactly as the reference
	 * harness does (no length prefix, no re-encoding). The seed PoC therefore
	 * still parses as-is. The fuzzer's mutations of these bytes vary the
	 * (classmapping ...) / (classpermissionset ...) / (classpermission ...)
	 * shapes that produce aliased classperms ownership.
	 *
	 * We do NOT prepend a synthetic scaffold around (data,size) because that
	 * would shift/garble the PoC seed and the CIL parser treats the whole
	 * buffer as one source. Instead we add a SECOND in-memory source that
	 * carries a stable aliasing template, letting the fuzzer's main buffer
	 * reference or collide with it. Both are real public cil_add_file calls.
	 */

	/* Aliasing template: a map class whose map perm and a classpermissionset
	 * can both reference the same (class (perm)) expression, so freeing one
	 * list owner leaves the other dangling at pre_verify time. Fixed bytes
	 * here just establish the dialect/branch; the fuzzer owns the real shapes
	 * via the main buffer. */
	static const char tmpl[] =
		"(class CLS (P))\n"
		"(classorder (CLS))\n"
		"(classpermission CP)\n"
		"(classmap MC (MP))\n"
		"(classmapping MC MP (CLS (P)))\n"
		"(classpermissionset CP (CLS (P)))\n";

	if (cil_add_file(db, "alias_tmpl", (const uint8_t *)tmpl, sizeof(tmpl) - 1) != SEPOL_OK)
		goto exit;

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* Drives cil_build_ast -> cil_resolve_ast -> cil_post_process ->
	 * cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper ->
	 * __cil_verify_map_class -> cil_symtab_map -> hashtab_map ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms.  This is the
	 * anchor path that reaches the crash region. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: emit the policy configuration text from the SAME compiled,
	 * post-verified database. This drives cil_write_policy_conf, which walks
	 * the AST again (cil_tree_walk / cil_te_rules_to_policy) and expands
	 * class/perm sets (cil_expand_class) over the same aliased classperms
	 * state — a public entry point no accepted harness exercises on this
	 * state. If the aliased ownership leaves anything dangling, this second
	 * independent traversal reads it along a different path than the
	 * pre_verify walk. */
	dev_null = fopen("/dev/null", "w");
	if (dev_null != NULL) {
		cil_write_policy_conf(dev_null, db);
	}

	/* Also exercise the binary build path on the same state. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	return 0;
}