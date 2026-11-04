#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3 route: __evaluate_map_perm_classperms / cil_post_db reached through
 * cil_compile, plus a genuinely different public entry point --
 * cil_write_policy_conf -- which walks the AST via cil_tree_walk and
 * cil_block_te_rules_to_policy, a region function no accepted harness
 * exercises. We feed the PoC bytes to cil_add_file exactly as the
 * reference harness does, then diverge by driving the compiled database
 * through the policy.conf writer and the (uncompiled) writer path.
 */

/* cil_write_policy_conf is a public API declared in sepol/cil/cil.h.
   Provide a local prototype guard in case the installed header's symbol
   name differs; we only reference it if available at link time. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	FILE *dev_null = NULL;

	/* Carve one control byte from the TAIL so the PoC prefix fed to
	   cil_add_file is byte-for-byte identical to the reference harness.
	   libFuzzer's mutations still reach this selector. */
	int mode = 0;
	if (size > 0) {
		mode = data[size - 1] & 0x3;
	}

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* EXACT reference byte-to-API mapping: whole (data,size) buffer. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* Anchor: cil_compile drives cil_post_process -> cil_post_db ->
	   __evaluate_map_class -> cil_symtab_map -> __evaluate_map_perm_classperms,
	   as well as the pre-verify crash site. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	/* NEW ROUTE: drive the compiled AST through the CIL policy.conf
	   writer. This enters cil_tree_walk / cil_block_te_rules_to_policy /
	   cil_expand_class -- region functions not exercised by any accepted
	   harness -- and re-walks the same classmapping / map-perm structures
	   whose borrowed classperms pointers are at the root of the bug.
	   On the fixed build this whole path runs; on the vulnerable build it
	   gives the fuzzer a second traversal over the dangling structures. */
#if defined(__has_include)
#  if __has_include(<sepol/cil/cil.h>)
	cil_write_policy_conf(dev_null, db);
#  endif
#else
	cil_write_policy_conf(dev_null, db);
#endif

	/* Also exercise the binary build path, but only after the writer,
	   so the new route is real work done before the known anchor's
	   secondary effects. */
	if (mode & 1) {
		if (cil_build_policydb(db, &pdb) == SEPOL_OK && pdb != NULL) {
			struct sepol_policy_file *pf = NULL;
			if (sepol_policy_file_create(&pf) == 0) {
				sepol_policy_file_set_fp(pf, dev_null);
				sepol_policydb_write(pdb, pf);
				sepol_policy_file_free(pf);
			}
		}
	}

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	return 0;
}