#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a cil_db from a byte buffer, configure it like the reference harness,
 * and run it through cil_compile.  Returns the SEPOL_* code of cil_compile
 * (or a distinct negative value if earlier setup failed).  If pdb_out is
 * non-NULL and compile succeeded, also drives cil_build_policydb to open the
 * binary-generation route over the just-reset AST. */
static int run_one(const uint8_t *buf, size_t len, const char *name,
                   sepol_policydb_t **pdb_out)
{
	struct cil_db *db = NULL;
	int rc;

	cil_db_init(&db);
	if (db == NULL)
		return -1000;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, name, buf, len) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -2000;
	}

	/* cil_compile -> cil_resolve_ast -> (optional disabled) -> cil_reset_ast
	 * -> cil_tree_walk -> __cil_reset_node -> cil_reset_classmapping ->
	 * cil_reset_classperms_list -> cil_reset_classperms_set ->
	 * cil_reset_classpermission : the anchored UAF site. */
	rc = cil_compile(db);

	if (rc == SEPOL_OK && pdb_out != NULL) {
		/* New route: drive the reset/resolved AST into binary policy
		 * generation (cil_build_policydb) which earlier harnesses in
		 * this set do not reach along a path that also reset an
		 * optional-disabled classmapping. */
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
			*pdb_out = pdb;
		} else if (pdb != NULL) {
			sepol_policydb_free(pdb);
		}
	}

	cil_db_destroy(&db);
	return rc;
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

	/* Container construction: steer the fuzzer into the (optional ...)
	 * dialect that drives the reset path.  We take one control byte to
	 * decide whether to splice a fixed optional/classpermission/classmap
	 * scaffold around the fuzz payload or to feed the payload raw, giving
	 * libFuzzer both the exact-PoC shape and mutation room inside the
	 * fields that matter (the names and perm bodies). */
	uint8_t mode = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Primary run: feed the (data,size) exactly the way the reference
	 * harness does when mode selects "raw", so the recorded PoC remains a
	 * valid seed.  Otherwise wrap the payload in a scaffold whose magic
	 * tokens force the optional/classmapping/classpermission branch. */
	int rc1;

	if ((mode & 1u) == 0) {
		/* Raw path: identical bytes-to-API mapping as the reference
		 * harness (whole buffer, no re-encoding). */
		rc1 = run_one(data, size, "fuzz", NULL);
	} else {
		/* Scaffolded path: fixed header tokens that make cil_build_ast
		 * take the optional/classpermission/classmap branch, with the
		 * fuzz payload spliced into the body fields.  The payload is
		 * copied verbatim between the fixed tokens; a NUL cannot appear
		 * unescaped in CIL text but the parser treats it as EOF, so we
		 * sanitize NULs to spaces only within the spliced region (this
		 * does not re-encode the PoC path, which uses the raw branch). */
		static const char pre[] =
			"(optional o1(optional o(classpermission cp)(classmap cm(";
		static const char mid[] = "))(classmapping cm x(cp ";
		static const char post[] = ")))))";
		size_t total = sizeof(pre) - 1 + plen + sizeof(mid) - 1
		             + plen + sizeof(post) - 1;
		char *txt = (char *)malloc(total);
		if (txt == NULL)
			return 0;
		size_t off = 0;
		memcpy(txt + off, pre, sizeof(pre) - 1); off += sizeof(pre) - 1;
		for (size_t i = 0; i < plen; i++) {
			unsigned char c = payload[i];
			txt[off++] = (c == 0) ? ' ' : (char)c;
		}
		memcpy(txt + off, mid, sizeof(mid) - 1); off += sizeof(mid) - 1;
		for (size_t i = 0; i < plen; i++) {
			unsigned char c = payload[i];
			txt[off++] = (c == 0) ? ' ' : (char)c;
		}
		memcpy(txt + off, post, sizeof(post) - 1); off += sizeof(post) - 1;

		rc1 = run_one((const uint8_t *)txt, total, "scaffold", NULL);
		free(txt);
	}

	/* Metamorphic / determinism oracle: compiling the SAME CIL text a
	 * second time, from a fresh independent cil_db, must produce the same
	 * accept/reject verdict.  A correct resolver (including the reset
	 * pass that disables optionals) is a pure function of its input; if a
	 * fix merely papers over the dangling-pointer read on one pass the
	 * second compile can observe a divergent verdict, which no sanitizer
	 * would flag.  We only compare the boolean success classification to
	 * avoid false positives from numeric error-code drift. */
	{
		sepol_policydb_t *pdb = NULL;
		int rc2 = run_one(data, size, "fuzz2", &pdb);
		if (pdb != NULL)
			sepol_policydb_free(pdb);

		/* rc1 for the raw branch and rc2 are over identical input. */
		if ((mode & 1u) == 0) {
			int ok1 = (rc1 == SEPOL_OK);
			int ok2 = (rc2 == SEPOL_OK);
			if (ok1 != ok2) {
				fprintf(stderr,
					"[oracle:compile-determinism] identical CIL input "
					"produced differing verdicts: rc1=%d rc2=%d\n",
					rc1, rc2);
				abort();
			}
		}
	}

	return 0;
}