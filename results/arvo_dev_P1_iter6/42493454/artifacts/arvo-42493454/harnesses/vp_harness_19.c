#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3: __evaluate_map_class (cil_post_db route).
 *
 * Root cause: a map-class permission's classperms list is filled by
 * cil_resolve_classmapping with items owned by the classmapping node.
 * When an optional holding that classmapping is disabled, the subtree is
 * destroyed but cil_reset_perm does not clear cmp->classperms. Later
 * passes walk the dangling list. The PoC crashes in the pre_verify pass
 * (__cil_verify_map_class); H3 drives the SAME stale list through the
 * post_db pass (__evaluate_map_class -> cil_symtab_map), reached only if
 * pre_verify is satisfied -- hence the "extra valid mapping" scaffold.
 *
 * New route: this harness drives cil_write_policy_conf (a public entry
 * point not called by the accepted pre-verify harness) over the fully
 * compiled AST, so on a fixed build execution continues into policy.conf
 * emission (cil_te_rules_to_policy / classperm printing) and explores
 * that region too.
 */

/* Fixed scaffold: base policy (from the PoC dialect) + a map class
 * declared OUTSIDE the optional, and a valid mapping so pre_verify
 * sees a non-NULL classperms list for the map perm. The fuzzer owns
 * the body of the disabled optional (where the stale mapping lives). */
static const char PRELUDE[] =
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(type security_t)\n"
	"(type unlabeled_t)\n"
	"(class CLASS (perm_a perm_b))\n"
	"(classorder (CLASS))\n"
	"(classmap mapcls (mperm1 mperm2))\n"
	/* valid mapping -> mapcls perms get a non-NULL classperms list,
	   letting pre_verify pass and post_db reach __evaluate_map_class */
	"(classmapping mapcls mperm1 (CLASS (perm_a)))\n"
	"(classmapping mapcls mperm2 (CLASS (perm_b)))\n";

/* Fixed suffix: the optional wrapping the fuzz-controlled body.
   An unresolvable reference inside forces the resolver to disable the
   optional and re-run cil_resolve_ast with a reset, destroying the
   subtree that owns any classmapping list items appended there. */
static const char OPT_OPEN[] = "(optional o1\n";
static const char OPT_CLOSE[] =
	"\n(classmapping mapcls mperm1 (undeclared_class (undeclared_perm)))\n"
	")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	char *policy_conf = NULL;
	size_t policy_conf_len = 0;

	/* Build the combined CIL source: fixed scaffold + fuzzed optional body. */
	size_t total = sizeof(PRELUDE) - 1
		     + sizeof(OPT_OPEN) - 1
		     + size
		     + sizeof(OPT_CLOSE) - 1;

	char *buf = (char *)malloc(total + 1);
	if (!buf)
		return 0;

	size_t off = 0;
	memcpy(buf + off, PRELUDE, sizeof(PRELUDE) - 1);
	off += sizeof(PRELUDE) - 1;
	memcpy(buf + off, OPT_OPEN, sizeof(OPT_OPEN) - 1);
	off += sizeof(OPT_OPEN) - 1;
	if (size) {
		memcpy(buf + off, data, size);
		off += size;
	}
	memcpy(buf + off, OPT_CLOSE, sizeof(OPT_CLOSE) - 1);
	off += sizeof(OPT_CLOSE) - 1;
	buf[off] = '\0';

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* tolerate the duplicate mappings */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const char *)buf, off) != SEPOL_OK)
		goto exit;

	/* cil_compile runs: build_ast -> resolve_ast (which disables the
	   optional and resets/re-resolves) -> post_process. post_process
	   first runs pre_verify (__cil_verify_map_class, the PoC site) and
	   then, if it passes, cil_post_db -> __evaluate_map_class, the H3
	   site that walks cmp->classperms via cil_symtab_map. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: emit policy.conf over the fully compiled AST. This walks
	   the resolved tree (cil_te_rules_to_policy etc.) and prints the
	   classperms of rules referencing the map class -- another reader of
	   the same (possibly stale) list, reached by no accepted harness. */
	if (cil_write_policy_conf(db, &policy_conf, &policy_conf_len) == SEPOL_OK) {
		/* Oracle: a successfully-written policy.conf must be a valid
		   NUL-terminated buffer of the reported length; the library's
		   own contract. A length/pointer mismatch indicates corrupted
		   state (e.g. a stale list silently reused during emission). */
		if (policy_conf != NULL) {
			size_t actual = strnlen(policy_conf, policy_conf_len + 1);
			if (actual != policy_conf_len) {
				fprintf(stderr,
					"[oracle:policyconf_len] reported=%zu actual=%zu\n",
					policy_conf_len, actual);
				abort();
			}
		}
		free(policy_conf);
		policy_conf = NULL;
	}

exit:
	cil_db_destroy(&db);
	free(buf);
	return 0;
}