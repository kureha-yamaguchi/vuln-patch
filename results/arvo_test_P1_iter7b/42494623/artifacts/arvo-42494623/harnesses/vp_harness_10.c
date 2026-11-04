#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H8: cil_resolve_classmapping sharing classperms into a map perm.
 *
 * Root cause: an anonymous classpermission declared inside an optional block
 * that gets disabled during resolution is destroyed, but classmapping/classperms
 * pointers that were shared into other structures (e.g. a map perm's classperms
 * list by cil_resolve_classmapping) stay dangling; cil_reset_ast walks them and
 * dereferences freed memory.
 *
 * Anchor: keep the reference harness's bytes->cil_add_file mapping so the
 * recorded (optional ...(classpermission ...)(classmap ...)(classmapping ...))
 * PoC remains a valid seed and drives into cil_compile -> cil_resolve_ast ->
 * (optional disable) -> cil_reset_ast -> cil_reset_classmapping.
 *
 * NEW ROUTE: after compiling the same parsed/resolved state, drive it through
 * cil_write_policy_conf (a public entry point no accepted harness calls),
 * which walks the AST via cil_tree_walk into cil_block_te_rules_to_policy --
 * a region function not yet exercised by this set. This exercises the shared
 * classperms pointers along a text-emission path distinct from the binary
 * build path the other harnesses use.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	/* Minimal header to steer toward the classmapping dialect while still
	 * handing the raw fuzz bytes to the parser (so the PoC seed is valid).
	 * We prepend a scaffold that declares a map class + an optional block
	 * holding an anonymous classpermission referenced by a classmapping,
	 * then splice the fuzzed bytes in as additional policy text. */
	static const char scaffold[] =
		"(class CC (perm1))\n"
		"(classorder (CC))\n"
		"(classmap files (read))\n"
		"(optional o1\n"
		"  (optional o2\n"
		"    (classpermission anoncp)\n"
		"    (classpermissionset anoncp (CC (perm1)))\n"
		"    (classmapping files read (CC (perm1)))\n"
		"  )\n"
		")\n";

	size_t scaf_len = sizeof(scaffold) - 1;
	size_t total = scaf_len + size;
	char *buf = (char *)malloc(total + 1);
	if (buf == NULL)
		return 0;
	memcpy(buf, scaffold, scaf_len);
	if (size)
		memcpy(buf + scaf_len, data, size);
	buf[total] = '\0';

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same bytes->API mapping as the reference harness (NUL-less buffer,
	 * length-delimited), preserving the recorded PoC as a seed. */
	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, total) != SEPOL_OK)
		goto exit;

	/* Drives cil_build_ast -> cil_resolve_ast (optional disabling, the
	 * re-resolve loop, cil_reset_ast -> cil_reset_classmapping ->
	 * cil_reset_classperms_list -> cil_reset_classperms_set ->
	 * cil_reset_classpermission). This is the anchored path. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE #1: text policy emission over the resolved AST.
	 * cil_write_policy_conf is a public entry point not called by any
	 * accepted harness; it walks the AST and reaches
	 * cil_block_te_rules_to_policy, exercising the shared classperms
	 * pointers along a text path distinct from the binary build path. */
	dev_null = fopen("/dev/null", "w");
	if (dev_null != NULL) {
		cil_write_policy_conf(dev_null, db);
	}

	/* NEW ROUTE #2 (still a real route): build + write the binary form,
	 * which drives cil_binary_create_allocated_pdb's AST walks over the
	 * same post-reset state. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (pf == NULL) {
		if (sepol_policy_file_create(&pf) != 0)
			goto exit;
		if (dev_null == NULL) {
			dev_null = fopen("/dev/null", "w");
			if (dev_null == NULL)
				goto exit;
		}
		sepol_policy_file_set_fp(pf, dev_null);
		sepol_policydb_write(pdb, pf);
	}

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	free(buf);
	return 0;
}