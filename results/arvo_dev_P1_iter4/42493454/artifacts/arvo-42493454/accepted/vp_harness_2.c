#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H2: __cil_verify_classpermission
 *
 * Root cause: the pre-verification tree walk (cil_pre_verify ->
 * __cil_pre_verify_helper -> {__cil_verify_map_class |
 * __cil_verify_classpermission} -> __cil_verify_classperms) assumes the
 * classperms/classperms_set lists it dereferences are still live and
 * consistent. A malformed/duplicate classmapping-derived list that was
 * destroyed during AST build/resolve leaves dangling classperms pointers
 * that __cil_verify_classperms reads (UAF).
 *
 * The PoC drives the MAP_PERM branch (via a map class). This harness keeps
 * the reference harness's exact byte-to-API mapping so the seed still
 * triggers, and adds a second compile pass whose input is the same fuzz
 * bytes wrapped in a (classpermission ...) scaffold so the walk reaches
 * __cil_verify_classpermission -> __cil_verify_classperms along the SET /
 * classpermission-node branch instead.
 */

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

	/* Same byte-to-API mapping as the reference harness: raw bytes, no
	 * length prefix, no re-encoding. */
	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
		goto exit;

	/* cil_compile runs build_ast -> resolve_ast -> fqn_qualify ->
	 * cil_post_process -> cil_pre_verify -> cil_tree_walk ->
	 * __cil_pre_verify_helper -> __cil_verify_classpermission /
	 * __cil_verify_map_class -> __cil_verify_classperms. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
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

	/*
	 * PASS 1 — ANCHOR.
	 * Feed the fuzz bytes to the API exactly as the reference harness
	 * does. This keeps the recorded PoC a valid, crashing seed and
	 * covers the MAP_PERM branch of __cil_verify_classperms.
	 */
	run_compile(data, size);

	/*
	 * PASS 2 — EXPLORE (H2).
	 * Build the variant container in the harness: a minimal, valid CIL
	 * header that makes the compiler reach the pre-verify walk, plus a
	 * (classpermission ...) node whose expression body is spliced from
	 * the fuzz bytes. This steers execution through
	 * __cil_verify_classpermission -> __cil_verify_classperms (the SET /
	 * classpermission-node branch), a caller the PoC does not exercise
	 * but which makes the identical "classperms list still live"
	 * assumption at a different fix site.
	 *
	 * The fuzz bytes are placed inside the classpermission expression so
	 * mutations vary the classperms/classpermissionset references that
	 * __cil_verify_classpermission dereferences.
	 */
	{
		static const char head[] =
			"(sid SID)\n"
			"(sidorder (SID))\n"
			"(class c (p))\n"
			"(classorder (c))\n"
			"(classpermission cp)\n"
			"(classpermissionset cp (c (p)))\n"
			"(classpermission fuzzcp (";
		static const char tail[] = "))\n";

		size_t hlen = sizeof(head) - 1;
		size_t tlen = sizeof(tail) - 1;
		/* Cap splice payload to keep per-input work bounded. */
		size_t plen = size;
		if (plen > 8192)
			plen = 8192;

		size_t total = hlen + plen + tlen;
		char *wrapped = (char *)malloc(total + 1);
		if (wrapped != NULL) {
			memcpy(wrapped, head, hlen);
			memcpy(wrapped + hlen, data, plen);
			memcpy(wrapped + hlen + plen, tail, tlen);
			wrapped[total] = '\0';

			run_compile((const uint8_t *)wrapped, total);
			free(wrapped);
		}
	}

	return 0;
}