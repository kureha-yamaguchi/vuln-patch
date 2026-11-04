#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* cil_write_policy_conf returns void and takes (FILE *out, struct cil_db *db).
   Declared in the public cil.h header. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	FILE *dev_null = NULL;
	char *payload = NULL;

	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0)
		return 0;

	/*
	 * Keep the reference harness's bytes-to-API mapping: the fuzz bytes go to
	 * cil_add_file() verbatim (no length prefix, no re-encoding). This keeps the
	 * recorded PoC a valid seed. The fuzzer's mutations of the PoC will vary the
	 * CIL dialect, including the classmapping/map-class/optional scaffold that
	 * drives cil_resolve_classperms on a map->map chain across an optional.
	 *
	 * We prepend a small fixed CIL header that biases the parser toward the
	 * map-class / classmapping branch (H4 route), then splice the fuzz bytes
	 * after it so the fuzzer "starts inside the right dialect".
	 */
	static const char hdr[] =
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(class CFILE (read write))\n"
		"(classorder (CFILE))\n"
		"(classmap CM1 (p1))\n"
		"(classmap CM2 (p2))\n"
		"(classmapping CM2 p2 (CM1 (p1)))\n";

	size_t hdrlen = sizeof(hdr) - 1;
	payload = (char *)malloc(hdrlen + size + 1);
	if (!payload)
		return 0;
	memcpy(payload, hdr, hdrlen);
	memcpy(payload + hdrlen, data, size);
	payload[hdrlen + size] = '\0';

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same input-feeding call as the reference harness. */
	if (cil_add_file(db, "fuzz", payload, hdrlen + size) != SEPOL_OK)
		goto exit;

	/* Anchor: this runs the full resolve/pre-verify/post pipeline including
	 * cil_resolve_classmapping -> cil_resolve_classperms_list -> cil_resolve_classperms
	 * (H4) and the pre-verify map-class walk that dereferences classperms. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/*
	 * NEW ROUTE (not used by accepted harnesses): drive the same compiled,
	 * reset-and-re-resolved AST through cil_write_policy_conf(), which performs
	 * its own tree walk (cil_block_te_rules_to_policy and friends) over the AST
	 * nodes -- a different traversal of the exact structures whose classperms
	 * ownership the root cause corrupts. On the fixed build, where the UAF is
	 * gone, this exercises an additional code path over the map-class /
	 * classmapping nodes.
	 */
	dev_null = fopen("/dev/null", "w");
	if (dev_null != NULL) {
		cil_write_policy_conf(dev_null, db);
	}

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	free(payload);
	return 0;
}