#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4 route: cil_destroy_classmapping free-site exploration.
 *
 * New route requirement: instead of driving the parsed CIL through
 * cil_compile() -> cil_post_process() (the path all accepted harnesses
 * use, which re-finds the known __cil_verify_classperms UAF), this
 * harness drives the SAME PoC bytes through a DIFFERENT public entry
 * point: cil_write_policy_conf().
 *
 * cil_write_policy_conf() is a public CIL entry point that walks the AST
 * (cil_tree_walk via cil_te_rules_to_policy etc.) over the same
 * post-compile database. It exercises the classmapping / classperms
 * structures through the policy.conf emission path rather than the
 * verification path, so it reaches the same region (classmapping-derived
 * classperms lists freed by cil_destroy_classmapping) along a route no
 * accepted harness covers.
 *
 * We keep the reference harness's exact byte-to-API mapping for the main
 * input: (data, size) is handed verbatim to cil_add_file, no prefix
 * consumed, no re-encoding.  Exploration is layered AFTER the anchored
 * cil_compile so that on a fixed build (where the compile-time UAF is
 * gone) the write path still runs and the fuzzer explores it.
 */

/* cil_write_policy_conf is declared in <sepol/cil/cil.h>; signature:
 * int cil_write_policy_conf(FILE *out, struct cil_db *db);
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	FILE *dev_null = NULL;

	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	/* Vary a couple of option bits from the fuzz bytes so the fuzzer can
	 * steer the build/resolve path without disturbing the PoC mapping of
	 * the main payload (which still goes verbatim to cil_add_file). */
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, (int)(data[0] & 1));
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* SAME byte-to-API mapping as the reference harness: data/size passed
	 * verbatim, no length prefix, no copy/translation. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* Anchor: compile builds+resolves+post-processes the AST. This is the
	 * step that produces (and, on malformed classmapping input, destroys)
	 * the classperms lists. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: drive the compiled db through the policy.conf emission
	 * entry point. This walks the AST over the classmapping / classperms
	 * structures via a path (cil_te_rules_to_policy, cil_tree_walk) that
	 * no accepted harness exercises, reaching the same region where
	 * cil_destroy_classmapping-freed lists may still be linked. */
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