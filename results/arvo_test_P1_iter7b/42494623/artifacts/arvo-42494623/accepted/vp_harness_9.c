#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Synthesized CIL prefix that forces the macro-copy classperms_set route:
 * a macro body carrying a classperms_set reference, invoked (via call) inside
 * an optional block whose declaration may be disabled during resolution. The
 * fuzzed PoC bytes are spliced on afterwards so mutation can reshape the
 * optional/classmap/classpermission structure that seeds the dangling pointer. */
static const char g_prefix[] =
    "(class CFILE (readf writef))\n"
    "(classorder (CFILE))\n"
    "(classpermission cp_base)\n"
    "(classpermissionset cp_base ((CFILE (readf))))\n"
    "(macro m_cps ((classpermission ARG))\n"
    "  (classmapping cm_map mperm (ARG)))\n";

static int compile_bytes(const uint8_t *buf, size_t len, int do_build)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int rc_compile = -1;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const char *)buf, len) != SEPOL_OK)
		goto out;

	/* cil_compile -> cil_resolve_ast -> (optional disable) -> cil_reset_ast.
	 * The macro/call expansion along the way runs cil_copy_ast which copies
	 * classperms_set references (cil_copy_classperms_set). */
	rc_compile = (cil_compile(db) == SEPOL_OK) ? 1 : 0;

	if (do_build && rc_compile == 1) {
		if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
			sepol_policydb_optimize(pdb);
		}
	}

out:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	return rc_compile;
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

	/* Build the variant container in the harness: fixed CIL header/declaration
	 * bytes that make the compiler take the macro-copy + optional-disable
	 * branch, with the fuzzed PoC spliced into the structural fields. */
	size_t plen = sizeof(g_prefix) - 1;
	size_t total = plen + size;

	/* Route A: prefix + raw fuzz bytes. This drives cil_copy_ast macro
	 * expansion over a classperms_set before the resolve/reset walk that
	 * reaches cil_reset_classpermission. */
	{
		uint8_t *buf = (uint8_t *)malloc(total + 1);
		if (!buf)
			return 0;
		memcpy(buf, g_prefix, plen);
		memcpy(buf + plen, data, size);
		buf[total] = '\0';
		int rc_a = compile_bytes(buf, total, 1);
		free(buf);

		/* Metamorphic oracle: compiling the identical byte sequence twice via
		 * two independent databases must agree on success/failure. Parsing +
		 * building + resolving is deterministic for any correct
		 * implementation; a disagreement means state leaked across the
		 * optional-disable / copy path (the exact region under analysis). */
		if (rc_a == 0 || rc_a == 1) {
			uint8_t *buf2 = (uint8_t *)malloc(total + 1);
			if (buf2) {
				memcpy(buf2, g_prefix, plen);
				memcpy(buf2 + plen, data, size);
				buf2[total] = '\0';
				int rc_b = compile_bytes(buf2, total, 0);
				free(buf2);
				/* rc_b only reflects compile (do_build=0); compare the compile
				 * verdict portion of rc_a is also compile-driven, so they must
				 * match. */
				if ((rc_b == 0 || rc_b == 1) && rc_b != rc_a) {
					fprintf(stderr,
						"[oracle:compile-determinism] identical CIL compiled to "
						"differing verdicts (%d vs %d)\n", rc_a, rc_b);
					abort();
				}
			}
		}
	}

	/* Route B: anchor exactly on the recorded PoC mapping — raw (data,size)
	 * straight into cil_add_file, no prefix — so the seeded PoC still drives
	 * the known classmapping/optional path, while mutations explore around it. */
	{
		int saved_errno_unused = 0;
		(void)saved_errno_unused;
		compile_bytes(data, size, 1);
	}

	return 0;
}