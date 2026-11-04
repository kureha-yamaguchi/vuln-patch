#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* H4 route: common/classcommon declared with an optional-disable trigger,
 * driving cil_resolve_classcommon's cil_symtab_map over class->perms, then
 * routing the resolved AST through cil_write_policy_conf (cil_te_rules_to_policy
 * -> cil_tree_walk), a public entry point no accepted harness exercises. */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	enum cil_log_level log_level = CIL_ERR;
	int target = SEPOL_TARGET_SELINUX;
	int policyvers = POLICYDB_VERSION_MAX;
	struct cil_db *db = NULL;
	FILE *dev_null = NULL;

	if (!g_init) {
		cil_set_log_level(log_level);
		g_init = 1;
	}

	/* Build the common/classcommon variant container in the harness.
	 * A base policy scaffold plus a common declared inside an optional that
	 * is disabled by an unresolvable reference, with a classcommon tying a
	 * class to that common, forcing re-resolve after the optional subtree
	 * is destroyed. The fuzz bytes own the rest of the policy so the PoC
	 * (a plain CIL file) is still fed through cil_add_file unchanged. */
	static const char scaffold[] =
		"(class CLS (p0 p1))\n"
		"(common cbase (cp0 cp1))\n"
		"(optional opt_h4\n"
		"  (common cinner (ip0 ip1))\n"
		"  (classcommon CLS cinner)\n"
		"  (type UNDECLARED_H4_TRIGGER_TYPE)\n"
		"  (allow UNDECLARED_H4_TRIGGER_TYPE self (CLS (p0)))\n"
		")\n"
		"(classcommon CLS cbase)\n";

	/* Primary buffer: fuzz bytes verbatim, NUL terminated, same mapping the
	 * reference harness uses (data,size straight into cil_add_file). */
	char *primary = (char *)malloc(size + 1);
	if (!primary)
		return 0;
	if (size)
		memcpy(primary, data, size);
	primary[size] = '\0';

	/* ---- Route 1: fuzz bytes spliced AFTER the H4 scaffold. The scaffold
	 * drives cil_resolve_classcommon down the optional-disable + re-resolve
	 * path (new route), the fuzz bytes carry the PoC content to still reach
	 * the anchored verify site when present. ---- */
	{
		size_t scl = sizeof(scaffold) - 1;
		char *combined = (char *)malloc(scl + size + 2);
		if (combined) {
			memcpy(combined, scaffold, scl);
			combined[scl] = '\n';
			if (size)
				memcpy(combined + scl + 1, data, size);
			combined[scl + 1 + size] = '\0';

			struct cil_db *db2 = NULL;
			cil_db_init(&db2);
			cil_set_disable_dontaudit(db2, 0);
			cil_set_multiple_decls(db2, 1);
			cil_set_disable_neverallow(db2, 1);
			cil_set_preserve_tunables(db2, 0);
			cil_set_mls(db2, -1);
			cil_set_target_platform(db2, target);
			cil_set_policy_version(db2, policyvers);
			cil_set_attrs_expand_generated(db2, 0);

			if (cil_add_file(db2, "h4_scaffold",
			                 (const uint8_t *)combined,
			                 scl + 1 + size) == SEPOL_OK) {
				if (cil_compile(db2) == SEPOL_OK) {
					/* New route into the region: dump the
					 * resolved AST to policy.conf, which
					 * walks the tree via cil_te_rules_to_policy
					 * and reads classperms independently of
					 * cil_pre_verify. */
					dev_null = fopen("/dev/null", "w");
					if (dev_null) {
						cil_write_policy_conf(dev_null, db2);
						fclose(dev_null);
						dev_null = NULL;
					}
				}
			}
			cil_db_destroy(&db2);
			free(combined);
		}
	}

	/* ---- Route 2: fuzz bytes alone, but routed through the policy.conf
	 * writer rather than the policydb/optimize/write chain the reference
	 * harness uses. This preserves the exact PoC byte-to-API mapping
	 * (data,size -> cil_add_file) so the seed PoC is valid, while taking a
	 * different public exit (cil_write_policy_conf) into the region. ---- */
	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, policyvers);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	/* Public entry point not called by any accepted harness route here:
	 * walks the resolved AST and prints classperms of avrules referencing
	 * map classes / classpermissions, reading the same lists the root cause
	 * leaves dangling. */
	cil_write_policy_conf(dev_null, db);

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	free(primary);
	return 0;
}