#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* H6: route into the region via cil_write_policy_conf (policy.conf output),
 * a public entry point no accepted harness calls. It walks the resolved AST
 * (cil_tree_walk -> cil_te_rules_to_policy) and reads classperms of rules
 * referencing map classes / classpermissions -- the same dangling list the
 * root cause describes, reached through a different pass than pre_verify. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	FILE *out = NULL;

	if (size < 1)
		return 0;

	/* Carve one control byte to vary library options (given full range),
	 * then feed the REMAINING bytes to cil_add_file exactly as the
	 * reference harness feeds (data, size) -- same mapping, no re-encode. */
	uint8_t ctl = data[0];
	const uint8_t *payload = data + 1;
	size_t payload_size = size - 1;

	int mls              = (ctl & 0x01) ? 1 : -1;
	int target           = (ctl & 0x02) ? SEPOL_TARGET_SELINUX : SEPOL_TARGET_SELINUX;
	int disable_dontaudit= (ctl & 0x04) ? 1 : 0;
	int multiple_decls   = (ctl & 0x08) ? 1 : 0;
	int disable_neverallow = (ctl & 0x10) ? 1 : 0;
	int preserve_tunables  = (ctl & 0x20) ? 1 : 0;
	int attrs_expand       = (ctl & 0x40) ? 1 : 0;

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, attrs_expand);

	if (cil_add_file(db, "fuzz", payload, payload_size) != SEPOL_OK)
		goto exit;

	/* cil_compile may itself crash at the pre_verify site on the PoC;
	 * when it does NOT (mutated inputs where pre_verify passes), we take
	 * the NEW route below. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: policy.conf writer walks the resolved AST and reads
	 * classperms through cil_te_rules_to_policy / cil_tree_walk. This is
	 * the H6 sibling site for the same dangling-classperms root cause,
	 * and cil_write_policy_conf is a public entry point not called by
	 * any accepted harness. */
	out = fopen("/dev/null", "w");
	if (out == NULL)
		goto exit;

	cil_write_policy_conf(out, db);

exit:
	if (out != NULL)
		fclose(out);
	cil_db_destroy(&db);
	return 0;
}