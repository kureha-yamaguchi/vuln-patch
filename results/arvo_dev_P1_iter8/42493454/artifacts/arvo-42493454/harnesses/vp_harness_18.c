#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H2: cil_reset_classperms sibling route.
 *
 * Anchor: feed the fuzz bytes to cil_add_file + cil_compile exactly as the
 * reference harness does (so the recorded PoC is a valid seed).
 *
 * Explore: splice a nested-optional scaffold IN FRONT of the fuzz payload so
 * the compiler is driven through multiple reset passes
 * (cil_resolve_ast -> optional disabled -> cil_reset_ast ->
 *  cil_reset_class -> cil_reset_classperms), and then open a NEW route into the
 * region by also calling cil_write_policy_conf (a public entry that walks the
 * resolved AST via cil_block_te_rules_to_policy -> cil_tree_walk), a function
 * no accepted harness calls.
 *
 * The fuzzer owns the names / depth / payload via the carved bytes; we only
 * provide the fixed dialect header that forces the nested-optional branch.
 */

/* Fixed prelude: classmap + classmapping outside the optionals, and nested
 * optionals each containing a classpermissionset plus an unresolvable
 * reference that forces disablement -> reset -> re-resolve. */
static const char g_prelude[] =
    "(class CLS (perm1 perm2))\n"
    "(classorder (CLS))\n"
    "(classmap MAP (mperm))\n"
    "(classpermission NAMEDCP)\n"
    "(classmapping MAP mperm (CLS (perm1 perm2)))\n"
    "(optional opta\n"
    "  (classpermissionset NAMEDCP (CLS (perm1)))\n"
    "  (optional optb\n"
    "    (classmapping MAP mperm (CLS (perm2)))\n"
    "    (allow UNDECLARED_TYPE self (CLS (perm1)))\n"
    "  )\n"
    ")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	uint8_t *buf = NULL;
	size_t prelude_len = sizeof(g_prelude) - 1;
	size_t total;

	cil_set_log_level(CIL_ERR);

	/* Build the combined input: scaffold prelude + raw fuzz payload.
	 * The fuzz bytes are spliced in VERBATIM (same bytes-to-API mapping as
	 * the reference harness), so the recorded PoC remains a valid seed. */
	total = prelude_len + size;
	buf = (uint8_t *)malloc(total ? total : 1);
	if (buf == NULL)
		return 0;
	memcpy(buf, g_prelude, prelude_len);
	if (size)
		memcpy(buf + prelude_len, data, size);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", buf, total) != SEPOL_OK)
		goto exit;

	/* Anchor: this drives build_ast -> resolve_ast (reset passes) ->
	 * post_process -> pre_verify -> __cil_verify_map_class ->
	 * __cil_verify_classperms, exactly the crash stack. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: emit the resolved AST as a policy.conf. This walks the AST
	 * again through cil_write_policy_conf -> cil_block_te_rules_to_policy ->
	 * cil_tree_walk, a public entry point no accepted harness exercises, so
	 * any stale classperms pointer surviving the reset passes is dereferenced
	 * here along a path the fix may not have hardened. */
	{
		FILE *dev_null = fopen("/dev/null", "w");
		if (dev_null != NULL) {
			cil_write_policy_conf(dev_null, db);
			fclose(dev_null);
		}
	}

	/* Also drive the binary path so post_db / binary emission runs over the
	 * same reset-affected structures. */
	if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
		(void)sepol_policydb_optimize(pdb);
	}

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	free(buf);
	return 0;
}