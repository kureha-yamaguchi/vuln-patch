#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void init_db(struct cil_db **db)
{
	cil_db_init(db);
	cil_set_disable_dontaudit(*db, 0);
	cil_set_multiple_decls(*db, 0);
	cil_set_disable_neverallow(*db, 0);
	cil_set_preserve_tunables(*db, 0);
	cil_set_mls(*db, -1);
	cil_set_target_platform(*db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(*db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(*db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	struct cil_db *variant_db = NULL;
	struct cil_db *anchor_db = NULL;
	sepol_policydb_t *pdb = NULL;
	char cil[2048];
	char declared[32], alternate[32], missing[32];
	const char *referenced;
	const char *failure_type;
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}
	if (size < 10 || size > 16384)
		return 0;

	/*
	 * Keep every byte value available to the fuzzer while making CIL
	 * identifiers syntactically valid. Independent bytes control whether
	 * the surviving set names the optional declaration, whether the
	 * optional is nested, and whether resolution must disable it.
	 */
	snprintf(declared, sizeof(declared), "cp_%02x%02x",
		 data[0], data[1]);
	snprintf(alternate, sizeof(alternate), "cp_%02x%02x",
		 data[3], data[4]);
	snprintf(missing, sizeof(missing), "missing_%02x%02x",
		 data[2], data[9]);
	referenced = (data[5] & 0x80) ? alternate : declared;
	failure_type = (data[7] & 0x80) ? "src_t" : missing;

	if (data[6] & 0x80) {
		n = snprintf(cil, sizeof(cil),
			"(class file (read))"
			"(classorder (file))"
			"(type src_t)(type dst_t)"
			"(classpermission live)"
			"(classpermissionset live (%s))"
			"(optional outer"
			" (classpermission %s)"
			" (classpermissionset %s (file (read)))"
			" (optional inner"
			"  (allow %s dst_t (file (read)))))"
			"(allow src_t dst_t (live))",
			referenced, declared, declared, failure_type);
	} else {
		n = snprintf(cil, sizeof(cil),
			"(class file (read))"
			"(classorder (file))"
			"(type src_t)(type dst_t)"
			"(classpermission live)"
			"(classpermissionset live (%s))"
			"(optional outer"
			" (optional inner"
			"  (classpermission %s)"
			"  (classpermissionset %s (file (read)))"
			"  (allow %s dst_t (file (read)))))"
			"(allow src_t dst_t (live))",
			referenced, declared, declared, failure_type);
	}

	if (n > 0 && (size_t)n < sizeof(cil)) {
		init_db(&variant_db);
		/* Exercise the generated retry with a separate MLS mode. */
		cil_set_mls(variant_db, (data[8] & 0x80) ? 1 : 0);
		if (cil_add_file(variant_db, "set-retry", cil, (size_t)n)
		    == SEPOL_OK &&
		    cil_compile(variant_db) == SEPOL_OK) {
			cil_build_policydb(variant_db, &pdb);
		}
		cil_db_destroy(&variant_db);
		sepol_policydb_free(pdb);
	}

	/* Preserve the recorded PoC's exact bytes-to-API mapping. */
	init_db(&anchor_db);
	if (cil_add_file(anchor_db, "fuzz", data, size) == SEPOL_OK)
		cil_compile(anchor_db);
	cil_db_destroy(&anchor_db);
	return 0;
}