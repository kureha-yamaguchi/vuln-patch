#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Run one full compile pass over a buffer, exactly as the reference harness
 * maps bytes to the API: raw (buf,len) into cil_add_file, then cil_compile.
 * This drives cil_resolve_ast (optional disable -> cil_reset_ast ->
 * cil_reset_class -> cil_symtab_map -> cil_reset_classperms) and then the
 * pre-verify walk (cil_post_process -> cil_pre_verify -> cil_tree_walk ->
 * __cil_pre_verify_helper -> __cil_verify_map_class -> __verify_map_perm_classperms
 * -> __cil_verify_classperms), which reads the possibly-stale classperms. */
static void run_compile(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
		goto out;

	if (cil_compile(db) != SEPOL_OK)
		goto out;

	/* build so later passes also run; errors ignored */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto out;

out:
	cil_db_destroy(&db);
	if (pdb)
		sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0)
		return 0;

	/* ---- ANCHOR ----
	 * Feed the fuzz bytes to the API exactly as the reference harness does:
	 * raw (data, size), no prefix consumed, no re-encoding. This keeps the
	 * recorded PoC valid and reproduces the original resolve/reset/verify
	 * path through __cil_verify_classperms. */
	run_compile(data, size);

	/* ---- EXPLORE (H2: cil_reset_classperms via multiple nested optionals) ----
	 * Wrap the same fuzz bytes inside a scaffold that forces several
	 * resolve-reset passes: nested optionals, each containing a classmapping
	 * / classpermissionset plus a deliberately unresolvable reference so the
	 * optional is disabled and its subtree is destroyed, while the map class
	 * and named classpermission are declared in the surviving outer scope.
	 * The classperms list items borrowed by the map perm / classpermission
	 * then point at freed classperms_set nodes, which the next pre-verify
	 * pass reads.
	 *
	 * We build the container (fixed CIL dialect text) in the harness and
	 * splice the fuzz bytes into the inner body, so the fuzzer starts inside
	 * the right branch and only mutates names / nesting / references. */
	{
		static const char prefix[] =
			"(sid SID)\n"
			"(sidorder (SID))\n"
			"(type security_t)\n"
			"(class CLS (p))\n"
			"(classorder (CLS))\n"
			"(classmap MC (mp))\n"
			"(classpermission NAMEDCP)\n"
			"(optional opta\n"
			"  (classmapping MC mp (CLS (p)))\n"
			"  (classpermissionset NAMEDCP (CLS (p)))\n"
			"  (optional optb\n"
			"    (classmapping MC mp (NAMEDCP))\n"
			"    (classpermissionset NAMEDCP (CLS (p)))\n"
			"    (optional optc\n"
			"      (type ref_to_undeclared_X)\n"
			"      (typeattributeset UNDECLARED_ATTR (ref_to_undeclared_X))\n";

		static const char suffix[] =
			"    )\n"
			"  )\n"
			")\n";

		size_t plen = sizeof(prefix) - 1;
		size_t slen = sizeof(suffix) - 1;
		size_t total = plen + size + slen;
		char *comp = (char *)malloc(total + 1);
		if (comp != NULL) {
			memcpy(comp, prefix, plen);
			memcpy(comp + plen, data, size);
			memcpy(comp + plen + size, suffix, slen);
			comp[total] = '\0';

			run_compile((const uint8_t *)comp, total);
			free(comp);
		}
	}

	return 0;
}