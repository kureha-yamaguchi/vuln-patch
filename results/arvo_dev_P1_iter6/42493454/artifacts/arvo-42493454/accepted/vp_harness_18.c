#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H2 / route-diversity harness.
 *
 * Root cause: a map-class permission's `classperms` list (and a named
 * classpermission's list) can be left dangling after the subtree that owns
 * its items is destroyed when an `optional` is disabled during resolution.
 * The pre-verify walk (__cil_pre_verify_helper -> __cil_verify_map_class ->
 * __verify_map_perm_classperms -> __cil_verify_classperms) then reads freed
 * memory.
 *
 * The reference harness drives the compiled db into cil_build_policydb (the
 * BINARY output path). This harness keeps the EXACT byte-to-API mapping for
 * the PoC (cil_add_file(db, "fuzz", data, size) -> cil_compile(db)), but then
 * opens a DIFFERENT route into the region: cil_write_policy_conf(), the
 * policy.conf text emitter. That path walks the resolved AST again
 * (cil_te_rules_to_policy -> cil_tree_walk -> ...) and reads classperms of
 * avrules/classmappings referencing a map class or classpermission -- the
 * same stale list the root cause leaves dangling (sibling hypothesis H6),
 * reached through a public entry point no accepted harness calls.
 *
 * cil_write_policy_conf is declared in <sepol/cil/cil.h>; do NOT re-declare it.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	enum cil_log_level log_level = CIL_ERR;
	int target = SEPOL_TARGET_SELINUX;
	int disable_dontaudit = 0;
	int multiple_decls = 0;
	int disable_neverallow = 0;
	int preserve_tunables = 0;
	int policyvers = POLICYDB_VERSION_MAX;
	int mls = -1;
	int attrs_expand_generated = 0;
	struct cil_db *db = NULL;
	FILE *dev_null = NULL;

	if (size == 0)
		return 0;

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

	/* SAME byte-to-API mapping as the reference harness: the PoC bytes are
	 * fed verbatim to the CIL parser. This keeps the recorded PoC a valid
	 * seed and reaches cil_compile -> cil_post_process -> cil_pre_verify
	 * -> __cil_verify_map_class (the original crash site). */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: on the fixed build (where the compile-time UAF is gone)
	 * drive the fully resolved AST through the policy.conf text emitter.
	 * This is a distinct public entry point (cil_write_policy_conf) that no
	 * accepted harness calls; it re-walks the AST and reads classperms of
	 * map classes / classpermissions referenced by avrules and classmappings
	 * -- exactly the lists the root cause can leave dangling. */
	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	(void)cil_write_policy_conf(dev_null, db);

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	return 0;
}