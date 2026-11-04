#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H1: __cil_verify_classperms reached via the CLASSPERMISSION / CLASSPERMISSIONSET
 * dialect instead of the MAP_CLASS dialect of the original PoC.
 *
 * Route: cil_compile -> cil_post_process -> cil_pre_verify ->
 *        __cil_pre_verify_helper (CIL_CLASSPERMISSION case) ->
 *        __cil_verify_classpermission -> __cil_verify_classperms (SET recursion).
 *
 * New API route for the set: this harness also drives cil_write_policy_conf
 * (not used before pre_verify by the reference harness in that ordering) over
 * the same compiled db so, on a fixed build, the fuzzer explores the policy-conf
 * emission path (cil_te_rules_to_policy region) after compilation.
 *
 * The (data,size) bytes are passed to cil_add_file exactly as the reference
 * harness does (NUL-free, no re-encoding), anchored by a fixed classpermission
 * scaffold prefix so the fuzzer starts inside the classpermission dialect.
 */

/* Fixed scaffold that puts the compiler into the classpermission dialect and
 * makes the classpermission/classpermissionset nodes present so the
 * CIL_CLASSPERMISSION verify branch runs over live-or-dangling classperms. */
static const char g_prefix[] =
	"(class c (p0 p1))\n"
	"(classorder (c))\n"
	"(classpermission cp)\n"
	"(classpermissionset cp (c (p0)))\n"
	"(classpermission cp2)\n"
	"(classpermissionset cp2 (cp))\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;

	cil_set_log_level(CIL_ERR);

	/* Build the input buffer: fixed classpermission-dialect scaffold followed
	 * by the fuzzer-controlled bytes verbatim (same mapping as the reference
	 * harness, which lets the recorded PoC remain a valid seed body). */
	size_t prefix_len = sizeof(g_prefix) - 1;
	size_t total = prefix_len + size;
	uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
	if (buf == NULL)
		return 0;
	memcpy(buf, g_prefix, prefix_len);
	if (size)
		memcpy(buf + prefix_len, data, size);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);       /* allow re-declares: exercises the
	                                        duplicate/anonymous destroy path that
	                                        creates the dangling classperms */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", buf, total) != SEPOL_OK)
		goto exit;

	/* cil_compile runs cil_post_process -> cil_pre_verify, which walks every
	 * CIL_CLASSPERMISSION node through __cil_verify_classpermission ->
	 * __cil_verify_classperms, including the SET branch recursion. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* New route not taken by the reference harness in this position:
	 * emit the human-readable policy.conf over the compiled db. This drives
	 * cil_write_policy_conf / cil_te_rules_to_policy region, giving the fuzzer
	 * an additional exploration surface once pre_verify succeeds on a fixed
	 * build. */
	{
		FILE *out = fopen("/dev/null", "w");
		if (out != NULL) {
			cil_write_policy_conf(out, db);
			fclose(out);
		}
	}

exit:
	cil_db_destroy(&db);
	free(buf);
	return 0;
}