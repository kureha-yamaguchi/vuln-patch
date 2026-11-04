#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4 harness: drive the anonymous classperms_set re-resolution path in
 * cil_resolve_classperms_set, reached from cil_resolve_ast's re-resolution
 * loop (pass > CIL_PASS_CALL1) after an optional is disabled.
 *
 * Route divergence from the accepted set:
 *  - We build a container that NESTS optionals so one is disabled, and places
 *    an ANONYMOUS classpermission set referenced across the optional boundary,
 *    forcing the "datum->name == NULL" recursion branch in
 *    cil_resolve_classperms_set.
 *  - We then push the resolved DB through cil_build_policydb, which reaches
 *    cil_binary_create_allocated_pdb -> cil_tree_walk (a region function NOT
 *    exercised by the accepted set) rather than stopping at the optimize/write
 *    steps generically.
 *
 * The fuzz bytes are spliced into the class/permission/identifier fields that
 * the classperms_set resolution dereferences, so libFuzzer can vary which
 * datum the anonymous set resolves to and whether it points at freed storage.
 */

static void run_compile(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* allow redeclarations: feeds re-resolve */
	cil_set_disable_neverallow(db, 1);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
		goto out;

	/* cil_compile runs build_ast -> resolve_ast (the re-resolution loop that
	 * calls cil_resolve_classperms_set and, on disable, cil_reset_ast). */
	if (cil_compile(db) != SEPOL_OK)
		goto out;

	/* cil_build_policydb -> cil_binary_create_allocated_pdb -> cil_tree_walk:
	 * a region route the accepted set does not take. Drive the resolved AST
	 * (which now holds any shared/anonymous classperms_set pointers) through it. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto out;

out:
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

	if (size == 0 || size > (1u << 20))
		return 0;

	/*
	 * ANCHOR: the raw fuzz bytes drive cil_add_file exactly as the reference
	 * harness does (no re-encoding, no length prefix). The recorded PoC seeds
	 * straight into this path.
	 */
	run_compile(data, size);

	/*
	 * EXPLORE: build a second CIL document in-harness that forces the
	 * anonymous-classperms-set-across-disabled-optional dialect, splicing fuzz
	 * bytes into the identifier/permission fields that
	 * cil_resolve_classperms_set resolves. This starts the fuzzer *inside* the
	 * H4 branch instead of making it rediscover the shape from the PoC.
	 *
	 * Layout:
	 *   (class C (P0 P1))                         <- concrete class + perms
	 *   (optional OUTER
	 *     (optional INNER
	 *       (classpermission CP (C (P0)))         <- named cp inside nested opt
	 *       (classmapping M K ((C (P0))))         <- anonymous classperms
	 *     )
	 *     (classpermissionset S (CP ...))         <- references CP by name/set
	 *   )
	 *   (booleanif ... )  / a require that fails  <- disables an optional,
	 *                                                forcing re-resolution and
	 *                                                reset of the shared set.
	 *
	 * We carve a small token from the fuzz bytes to perturb identifiers so the
	 * resolver may fail-to-find (disabling the optional) on some mutations and
	 * succeed on others, exercising both the live and dangling classperms_set
	 * ->set states across the re-resolution loop.
	 */
	{
		/* carve a short identifier fragment from the input */
		size_t tok_len = size < 8 ? size : 8;
		char tok[16];
		size_t j = 0;
		for (size_t i = 0; i < tok_len; i++) {
			unsigned char c = data[i];
			/* keep it a valid CIL identifier char */
			if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			    (c >= '0' && c <= '9') || c == '_')
				tok[j++] = (char)c;
		}
		if (j == 0)
			tok[j++] = 'x';
		tok[j] = '\0';

		/* pick, from the first byte, which reference the anonymous set uses:
		 * either the carved (possibly-missing) name -> likely disable path,
		 * or a known name -> likely resolve path. Give the fuzzer the full
		 * range; both branches are interesting. */
		unsigned char sel = size ? data[0] : 0;
		const char *ref = (sel & 1) ? tok : "CP";

		char doc[1024];
		int n = snprintf(doc, sizeof(doc),
			"(class C (P0 P1))\n"
			"(classorder (C))\n"
			"(sid SID0)\n"
			"(sidorder (SID0))\n"
			"(optional OUTER\n"
			"  (optional INNER\n"
			"    (classpermission CP (C (P0)))\n"
			"    (classmapping M K ((C (P0))))\n"
			"  )\n"
			"  (classpermissionset S (%s ((C (P1)))))\n"
			"  (classmapping M2 K2 (%s))\n"
			")\n"
			"(boolean B false)\n"
			"(optional O2\n"
			"  (type T_%s)\n"
			"  (classmapping M3 K3 ((C (P0))))\n"
			")\n",
			ref, ref, tok);

		if (n > 0 && (size_t)n < sizeof(doc))
			run_compile((const uint8_t *)doc, (size_t)n);
	}

	return 0;
}