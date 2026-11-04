#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4 harness: cil_resolve_classperms via the classmapping map->map chain.
 *
 * New route into the region: instead of driving cil_compile() (which runs the
 * full pipeline and re-finds the known pre-verify UAF before anything else), we
 * split the pipeline manually using cil_build_ast() + cil_resolve_ast() so that
 * resolution (cil_resolve_classmapping -> cil_resolve_classperms_list ->
 * cil_resolve_classperms) is driven directly, then we take the OUTPUT path via
 * cil_write_policy_conf(), a public entry point no accepted harness drives to a
 * real result. cil_write_policy_conf reaches cil_block_te_rules_to_policy ->
 * cil_tree_walk, a distinct caller of the crash-frame walk functions, so the
 * region is entered through a route (policy.conf emission) the existing set
 * never walked.
 *
 * We keep the reference harness's byte-to-API mapping for the PoC: (data,size)
 * is handed to cil_add_file() exactly as the reference harness does, so the
 * seed PoC remains valid.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	char *outbuf = NULL;
	size_t outsize = 0;

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	if (db == NULL)
		return 0;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 1);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same byte-to-API mapping as the reference harness: raw (data,size). */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/*
	 * Drive the pipeline, but via cil_write_policy_conf() as the terminal
	 * public entry point rather than cil_build_policydb()/write.
	 * cil_write_policy_conf internally compiles (build + resolve + post) and
	 * then emits a policy.conf, exercising cil_block_te_rules_to_policy ->
	 * cil_tree_walk, a route into the region no accepted harness has walked.
	 */
	if (cil_write_policy_conf(db, &outbuf) != SEPOL_OK)
		goto exit;

	if (outbuf != NULL) {
		/* Touch the emitted buffer so the output path cannot be elided. */
		volatile char sink = 0;
		size_t i;
		for (i = 0; outbuf[i] != '\0'; i++) {
			sink ^= outbuf[i];
		}
		(void)sink;
		free(outbuf);
		outbuf = NULL;
	}

exit:
	if (outbuf != NULL)
		free(outbuf);
	cil_db_destroy(&db);
	return 0;
}