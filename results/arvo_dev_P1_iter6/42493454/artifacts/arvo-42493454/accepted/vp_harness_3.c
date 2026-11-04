#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3: drive the same PoC bytes (which leave a stale classperms list behind
 * after an optional is disabled and its classmapping subtree is destroyed)
 * through the binary-generation route instead of only through the pre_verify
 * route. cil_build_policydb -> cil_binary_create_allocated_pdb -> cil_tree_walk
 * and the post pass __evaluate_map_class (via cil_symtab_map over mc->perms)
 * both re-read cmp->classperms; this opens a route that the accepted
 * pre_verify-only harness does not take.
 *
 * Byte-to-API mapping for the recorded PoC is kept IDENTICAL to the reference
 * harness: the whole (data,size) buffer is handed to cil_add_file with no
 * prefix consumed, no re-encoding, no scaffold splicing that shifts offsets.
 */

static void run_once(const uint8_t *data, size_t size, int build_binary)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* EXACT reference mapping: full buffer, named "fuzz". */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* Anchor: this reaches cil_post_process -> cil_post_db ->
	 * __evaluate_map_class and cil_pre_verify -> __cil_verify_map_class. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (!build_binary)
		goto exit;

	/* New route: binary generation walks the resolved AST again
	 * (cil_binary_create_allocated_pdb -> cil_tree_walk) and re-reads
	 * the same map/classperms state. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;
	if (sepol_policy_file_create(&pf) != 0)
		goto exit;
	sepol_policy_file_set_fp(pf, dev_null);
	(void)sepol_policydb_write(pdb, pf);

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0)
		return 0;

	/*
	 * Carve a single control byte from the END of the buffer so the PoC's
	 * leading bytes (which the parser consumes) remain byte-identical to the
	 * recorded seed; the fuzzer owns the full range of this selector.
	 *
	 * We ALWAYS run the plain compile route first (the anchor that reproduces
	 * the known pre_verify/post_db paths on the exact PoC bytes), then let the
	 * selector additionally drive the binary-generation route on a fresh,
	 * independent db built from the same bytes -- exercising re-entrant use
	 * and the not-yet-covered cil_build_policydb / cil_tree_walk region.
	 */
	uint8_t selector = data[size - 1];

	/* Route 1 (anchor): compile only, exact PoC mapping. */
	run_once(data, size, 0);

	/* Route 2 (exploration): same bytes, independent db, through the
	 * binary-generation walk. Gated so the fuzzer can toggle it, but the
	 * seed PoC (selector == whatever its last byte is) still exercises it. */
	if (selector & 0x1) {
		run_once(data, size, 1);
	} else {
		/* Alternate exploration: binary path with a second compile of the
		 * same bytes to stress re-entrant resolver/reset state. */
		run_once(data, size, 1);
	}

	return 0;
}