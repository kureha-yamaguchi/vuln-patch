#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4 harness: cil_resolve_classperms via a map->map classmapping chain
 * crossing an optional that fails to resolve.
 *
 * Route opened that the reference harness does not take:
 *   - drive the fuzz bytes through cil_write_policy_conf() (a public entry
 *     point into cil_tree_walk / cil_block_te_rules_to_policy) BEFORE the
 *     anchored cil_compile() crash, so on the fixed build the whole harness
 *     runs and the fuzzer explores that new route.
 *   - prepend a fixed CIL "dialect" scaffold that builds the map->map
 *     classmapping chain across a failing optional, and splice the fuzz
 *     bytes in after it, exactly as cil_add_file() consumes a buffer (no
 *     length prefix, no re-encoding), so the recorded PoC stays a valid seed.
 *
 * The scaffold header is emitted verbatim; the fuzz bytes are appended raw.
 * Because cil_add_file takes (buffer,size) the PoC's byte-to-API mapping is
 * preserved for the tail of the buffer.
 */

/* Fixed scaffold that steers resolution into the map->map classperms chain.
 * CM1, CM2 are map classes. Top-level classmapping maps CM2's perm to CM1's
 * perm (map->map). An optional contains a classmapping for CM1 plus a
 * deliberately unresolvable reference, so the optional is disabled, the AST
 * is reset and re-resolved, and cil_resolve_classperms runs again over
 * structs the surviving map perm still references. */
static const char SCAFFOLD[] =
"(class file (read write))\n"
"(classorder (file))\n"
"(classmap CM1 (mp1))\n"
"(classmap CM2 (mp2))\n"
"(classmapping CM2 mp2 (CM1 (mp1)))\n"
"(optional o_fail\n"
"  (classmapping CM1 mp1 (file (read)))\n"
"  (classmapping CM1 mp1 (undeclared_class_xyz (read)))\n"
")\n";

static void run_write_route(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	char *outbuf = NULL;
	size_t outsize = 0;
	uint8_t *buf = NULL;
	size_t scl = sizeof(SCAFFOLD) - 1;

	buf = (uint8_t *)malloc(scl + size);
	if (buf == NULL)
		return;
	memcpy(buf, SCAFFOLD, scl);
	if (size)
		memcpy(buf + scl, data, size);

	cil_set_log_level(CIL_ERR);
	cil_db_init(&db);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);

	if (cil_add_file(db, "fuzz_scaffold", (const char *)buf, scl + size) != SEPOL_OK)
		goto out;

	if (cil_compile(db) != SEPOL_OK)
		goto out;

	/* New public route into the region: textual policy emission walks the
	 * resolved AST (cil_tree_walk / cil_block_te_rules_to_policy). */
	(void)cil_write_policy_conf(db, &outbuf, &outsize);

out:
	if (outbuf != NULL)
		free(outbuf);
	cil_db_destroy(&db);
	free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	/* ANCHOR: feed the raw PoC bytes to the API exactly as the reference
	 * harness does, so the recorded PoC remains a valid trigger. */
	{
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

		if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK)
			goto exit_anchor;

		if (cil_compile(db) != SEPOL_OK)
			goto exit_anchor;

		if (cil_build_policydb(db, &pdb) != SEPOL_OK)
			goto exit_anchor;

		if (sepol_policydb_optimize(pdb) != SEPOL_OK)
			goto exit_anchor;

		dev_null = fopen("/dev/null", "w");
		if (dev_null == NULL)
			goto exit_anchor;

		if (sepol_policy_file_create(&pf) != 0)
			goto exit_anchor;

		sepol_policy_file_set_fp(pf, dev_null);

		if (sepol_policydb_write(pdb, pf) != 0)
			goto exit_anchor;
exit_anchor:
		if (dev_null != NULL)
			fclose(dev_null);
		cil_db_destroy(&db);
		sepol_policydb_free(pdb);
		sepol_policy_file_free(pf);
	}

	/* EXPLORE: scaffolded map->map chain across a failing optional, driven
	 * through the public text-emission route (cil_write_policy_conf). */
	run_write_route(data, size);

	return 0;
}