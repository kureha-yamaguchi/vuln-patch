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

static void compile_input(const uint8_t *input, size_t length,
			  int build_policydb)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	init_db(&db);
	if (cil_add_file(db, "fuzz", input, length) == SEPOL_OK &&
	    cil_compile(db) == SEPOL_OK && build_policydb)
		cil_build_policydb(db, &pdb);

	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	static const char header[] =
		"(class file (read write))"
		"(classorder (file))"
		"(sid kernel)(sidorder (kernel))"
		"(type fuzz_src_t)(type fuzz_dst_t)";
	char set_name[32], rule_name[32], missing_name[32];
	char failure[160], valid[1024], pruning[1536];
	const char *perm, *inner_failure, *outer_failure;
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}
	if (size < 9 || size > 32768)
		return 0;

	/* Identifiers remain valid CIL tokens for every value of these bytes. */
	snprintf(set_name, sizeof(set_name), "cp_%02x%02x",
		 data[0], data[size / 2]);
	snprintf(rule_name, sizeof(rule_name), "cp_%02x%02x",
		 data[0], (data[3] & 1) ? data[2] : data[size / 2]);
	snprintf(missing_name, sizeof(missing_name), "absent_%02x%02x",
		 data[5], data[size - 1]);
	perm = (data[4] & 1) ? "write" : "read";

	/*
	 * First exercise the same allow/set syntax through policydb creation.
	 * This is a separate, valid route through the public API before either
	 * the pruning attempt or the raw PoC can stop execution.
	 */
	n = snprintf(valid, sizeof(valid),
		     "%s(classpermission %s)"
		     "(classpermissionset %s (file (%s)))"
		     "(allow fuzz_src_t fuzz_dst_t (%s))",
		     header, set_name, set_name, perm, set_name);
	if (n > 0 && (size_t)n < sizeof(valid))
		compile_input((const uint8_t *)valid, (size_t)n, 1);

	/*
	 * The surviving allow rule precedes the nested optional. Resolution
	 * can bind its set reference before an unresolved type disables the
	 * optional that owns the classpermission. Vary which optional fails,
	 * the reference, the permission, and the unresolved type.
	 */
	n = snprintf(failure, sizeof(failure),
		     "(allow %s %s (file (%s)))",
		     (data[6] & 1) ? missing_name : "fuzz_src_t",
		     (data[6] & 1) ? "fuzz_dst_t" : missing_name, perm);
	if (n > 0 && (size_t)n < sizeof(failure)) {
		inner_failure = (data[7] & 1) ? failure : "";
		outer_failure = (data[7] & 1) ? "" : failure;
		n = snprintf(pruning, sizeof(pruning),
			     "%s(allow fuzz_src_t fuzz_dst_t (%s))"
			     "(optional fuzz_outer"
			       "(optional fuzz_inner"
			         "(classpermission %s)"
			         "(classpermissionset %s (file (%s)))"
			         "%s)"
			       "%s)",
			     header, rule_name, set_name, set_name, perm,
			     inner_failure, outer_failure);
		if (n > 0 && (size_t)n < sizeof(pruning))
			compile_input((const uint8_t *)pruning, (size_t)n, 0);
	}

	/* Preserve the reference target's exact raw-bytes-to-API mapping. */
	compile_input(data, size, 0);
	return 0;
}