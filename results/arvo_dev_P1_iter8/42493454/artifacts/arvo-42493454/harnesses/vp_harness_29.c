#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Public API in libsepol/cil/src/cil.c, prototype in cil.h.
 * Signature is: void cil_write_policy_conf(FILE *out, struct cil_db *db);
 * (text policy.conf writer — a different region consumer than cil_build_policydb) */

static int run_once(const uint8_t *data, size_t size, int write_conf)
{
	struct cil_db *db = NULL;
	FILE *dev_null = NULL;
	int rc = 0;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (write_conf) {
		/* Drive the compiled AST through the text policy.conf writer.
		 * This exercises cil_block_te_rules_to_policy -> cil_tree_walk,
		 * a different region consumer than cil_build_policydb. */
		dev_null = fopen("/dev/null", "w");
		if (dev_null != NULL) {
			cil_write_policy_conf(dev_null, db);
			fclose(dev_null);
			dev_null = NULL;
		}
	}

	rc = 1;
exit:
	cil_db_destroy(&db);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* NEW ROUTE: feed the exact PoC bytes through cil_compile and then,
	 * on success, through cil_write_policy_conf (the text-policy writer),
	 * which no accepted harness drives.  The byte-to-API mapping for the
	 * PoC is identical to the reference harness (same cil_add_file(data,
	 * size)), so the recorded PoC still reaches the vulnerable site; but
	 * the exploration beyond it travels the policy.conf walker rather
	 * than the binary policydb builder. */
	(void)run_once(data, size, 1);

	return 0;
}