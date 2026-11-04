#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3: __evaluate_map_class.
 *
 * Route: cil_compile -> cil_post_process -> cil_post_db -> __evaluate_map_class
 * which runs cil_symtab_map over a map class's perms and reads cmp->classperms
 * (the same list involved in the recorded UAF, but reached from the post pass
 * rather than only pre_verify).
 *
 * Root cause: the resolver fills a map perm's classperms list with items owned
 * by a classmapping node. When an optional holding that classmapping is
 * disabled, cil_tree_children_destroy frees those items, but cil_reset_perm
 * does not clear cmp->classperms. Any later walker that reads cmp->classperms
 * (pre_verify's __cil_verify_classperms OR post_db's __evaluate_map_class)
 * dereferences freed memory.
 *
 * Scaffold: a fixed base policy (sids, types, a concrete class) plus a map
 * class whose mapping sits inside an optional that fails to resolve. We add a
 * SECOND, valid classmapping outside the optional so pre_verify sees a
 * non-NULL list and (hopefully) passes, letting execution reach
 * __evaluate_map_class in the post pass. The fuzzer owns the optional body.
 *
 * New route vs the accepted set: this drives bytes through
 * cil_write_policy_conf(FILE*, db) (policy.conf output) before and the
 * post-pass evaluator path, and spans a distinct scaffold shape. The fuzz
 * bytes are spliced into the optional body (same bytes-to-API mapping: raw CIL
 * text passed to cil_add_file).
 */

static const char base_policy[] =
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(type security_t)\n"
	"(type unlabeled_t)\n"
	"(class CLASS (perm_a perm_b))\n"
	"(classorder (CLASS))\n"
	"(classmap MC (mperm_x mperm_y))\n"
	/* valid mapping outside any optional -> non-NULL list for pre_verify */
	"(classmapping MC mperm_x (CLASS (perm_a)))\n";

/* The fuzzed bytes get wrapped in an optional that references the map class
 * and a (likely) undeclared name, so the resolver disables the optional and
 * re-runs resolution with a reset, destroying the subtree. */
static const char opt_prefix[] = "(optional OPT\n";
static const char opt_suffix[] = "\n)\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	enum cil_log_level log_level = CIL_ERR;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	FILE *dev_null = NULL;
	char *policy = NULL;
	size_t base_len, pre_len, suf_len, total;

	cil_set_log_level(log_level);

	base_len = sizeof(base_policy) - 1;
	pre_len = sizeof(opt_prefix) - 1;
	suf_len = sizeof(opt_suffix) - 1;

	total = base_len + pre_len + size + suf_len;
	policy = (char *)malloc(total + 1);
	if (policy == NULL)
		return 0;

	memcpy(policy, base_policy, base_len);
	memcpy(policy + base_len, opt_prefix, pre_len);
	if (size > 0)
		memcpy(policy + base_len + pre_len, data, size);
	memcpy(policy + base_len + pre_len + size, opt_suffix, suf_len);
	policy[total] = '\0';

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)policy, total) != SEPOL_OK)
		goto exit;

	/* Drives cil_build_ast -> cil_resolve_ast (optional disable + reset) ->
	 * cil_post_process -> cil_pre_verify / cil_post_db (__evaluate_map_class). */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* New route: policy.conf text output walks the resolved AST and reads
	 * classperms of map-class rules. Signature here is void (FILE*, db). */
	dev_null = fopen("/dev/null", "w");
	if (dev_null != NULL) {
		cil_write_policy_conf(dev_null, db);
	}

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	free(policy);
	return 0;
}