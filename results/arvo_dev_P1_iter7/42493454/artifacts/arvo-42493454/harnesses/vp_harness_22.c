#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* H4 harness: anchor on the reference byte->API mapping (cil_add_file + cil_compile,
 * which drives the pre-verify walk that reaches __cil_verify_classperms through the
 * freed classperms), then open a NEW ROUTE by driving the same compiled DB through
 * the public policy-conf emission entry point cil_write_policy_conf() -- a function
 * no accepted harness calls. That path re-walks class/classperms data through
 * cil_te_rules_to_policy and the class/perm symtabs, exercising the same
 * classperms-liveness assumption along a different call chain. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	enum cil_log_level log_level = CIL_ERR;
	int target = SEPOL_TARGET_SELINUX;
	int disable_dontaudit = 0;
	int multiple_decls = 1;        /* allow duplicate/re-declared classmapping decls
	                                * so classperms_set free + later walk can race */
	int disable_neverallow = 0;
	int preserve_tunables = 0;
	int policyvers = POLICYDB_VERSION_MAX;
	int mls = -1;
	int attrs_expand_generated = 0;
	struct cil_db *db = NULL;
	FILE *out = NULL;

	if (size == 0)
		return 0;

	cil_set_log_level(log_level);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, policyvers);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	/* SAME byte->API mapping as the reference harness: feed (data,size) verbatim. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* Anchor: this drives cil_build_ast -> cil_resolve_ast -> cil_post_process,
	 * reaching the pre-verify walk and __cil_verify_classperms on the vulnerable
	 * build exactly as the reference harness does. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: emit the policy.conf text from the compiled DB. This public
	 * entry point is not called by any accepted harness. It re-walks the AST and
	 * reads class/classperms/perm symtab data (cil_te_rules_to_policy,
	 * cil_symtab_map over class perms) under the same "classperms list is live"
	 * assumption -- a second, independent dereference of the same data that a
	 * fix hardening only cil_pre_verify would not cover. */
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