#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a cil_db from (data,size) exactly as the reference harness maps bytes:
 * raw bytes handed to cil_add_file, no re-encoding, no length prefix. */
static struct cil_db *build_db(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* allow duplicate/re-declared classmappings */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}
	return db;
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

	/* ---- Primary route: anchor on the recorded PoC's own mapping ----
	 * Parse+compile the policy text. This drives cil_build_ast (which may
	 * free an anonymous/duplicate classmapping's classperms_set) and then
	 * cil_post_process -> cil_pre_verify -> cil_tree_walk ->
	 * __cil_pre_verify_helper -> __cil_verify_map_class -> cil_symtab_map ->
	 * hashtab_map -> __verify_map_perm_classperms -> __cil_verify_classperms,
	 * reaching the assigned H2 frame over the map-class perm hashtab. */
	struct cil_db *db = build_db(data, size);
	if (db == NULL)
		return 0;

	int rc1 = cil_compile(db);

	/* ---- New route: emit a human-readable policy.conf from the compiled db.
	 * cil_write_policy_conf walks the AST via cil_tree_walk and
	 * cil_te_rules_to_policy over classes/map classes -- a traversal of the
	 * same compiled structures that none of the compile-only harnesses take.
	 * If the classperms lifetime assumption is violated for the policy-conf
	 * walk the same way it is for the pre-verify walk, this surfaces it on a
	 * different innermost frame. Only run it when compilation succeeded so we
	 * don't report on inputs the library legitimately rejected. */
	if (rc1 == SEPOL_OK) {
		FILE *dev_null = fopen("/dev/null", "w");
		if (dev_null != NULL) {
			(void)cil_write_policy_conf(dev_null, db);
			fclose(dev_null);
		}
	}

	/* ---- Metamorphic oracle: compilation of identical bytes must be
	 * deterministic. Build a second, independent db from the same input and
	 * compile it; the success/failure verdict must agree. A fix that merely
	 * tolerates the freed classperms on one path but not another (or that
	 * leaves nondeterministic lifetime handling) would show as a disagreement
	 * here even without a sanitizer trap. This also re-drives the whole
	 * build/resolve/verify region a second time over the same bytes. */
	struct cil_db *db2 = build_db(data, size);
	if (db2 != NULL) {
		int rc2 = cil_compile(db2);
		if ((rc1 == SEPOL_OK) != (rc2 == SEPOL_OK)) {
			fprintf(stderr,
				"[oracle:cil_compile_determinism] identical input gave "
				"rc1=%d rc2=%d\n", rc1, rc2);
			abort();
		}
		cil_db_destroy(&db2);
	}

	cil_db_destroy(&db);
	return 0;
}