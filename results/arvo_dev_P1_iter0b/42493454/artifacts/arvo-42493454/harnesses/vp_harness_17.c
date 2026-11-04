#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-bug harness for the heap-use-after-free rooted in
 * cil_destroy_classmapping -> cil_destroy_classperms_list freeing
 * classperms that __cil_verify_classperms (reached via the map-class
 * perms symtab walk in cil_pre_verify) later dereferences.
 *
 * Strategy:
 *   - Anchor: feed (data,size) to cil_add_file exactly like the reference
 *     harness, then drive cil_compile() which walks into the touched
 *     __cil_verify_map_class / __cil_verify_classperms region.
 *   - Diverge: do it TWICE on two independent cil_db instances built from
 *     the SAME source bytes. Two independent compiles of identical source
 *     must reach the same verdict (both OK, or both fail). If they disagree,
 *     the classperms/map-class lifetime handling is order/state dependent,
 *     which is exactly the class of defect the UAF stems from.
 */

static int compile_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* allow dup decls: exercises copy/merge of classmappings */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	int rc = cil_add_file(db, "fuzz", data, size);
	if (rc != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1; /* parse rejected: not a valid verdict for comparison */
	}

	/* This is the call that walks cil_pre_verify -> __cil_verify_map_class
	 * -> cil_symtab_map -> __verify_map_perm_classperms -> __cil_verify_classperms. */
	rc = cil_compile(db);

	cil_db_destroy(&db);

	return (rc == SEPOL_OK) ? 1 : 0; /* 1 = compiled OK, 0 = compile failed */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	/* First compile: anchors the PoC on the original path (map-class verify). */
	int v1 = compile_once(data, size);

	/* Second, fully independent compile of the SAME bytes.
	 * Nothing is shared between the two cil_db instances, so a correct
	 * implementation is deterministic: same input -> same verdict. */
	int v2 = compile_once(data, size);

	/* Only compare when both runs actually parsed (verdict well-defined). */
	if (v1 >= 0 && v2 >= 0 && v1 != v2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical source gave "
			"different compile verdicts across independent cil_db "
			"instances: run1=%d run2=%d (size=%zu)\n",
			v1, v2, size);
		abort();
	}

	return 0;
}