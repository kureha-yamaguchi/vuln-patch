#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Harness H5: drive the SAME compiled CIL AST through the binary-emit /
 * verification-heavy path (cil_build_policydb -> cil_binary_create_allocated_pdb
 * -> cil_tree_walk over nodes, including classpermission nodes feeding
 * __cil_verify_classperms), opening a different route INTO the region than the
 * reset-only path the earlier harnesses used.
 *
 * The anchored byte-to-API mapping is kept IDENTICAL to the reference harness:
 * the PoC bytes are handed to cil_add_file verbatim, and cil_compile is called,
 * so the recorded PoC still reaches the reset path exactly as before. Beyond the
 * anchor we additionally (and before giving up) prepend a fixed CIL preamble to
 * a mutated copy of the input and compile THAT through a second db, exercising a
 * sibling parse/resolve/verify path with the same optional+classpermission
 * shaping that controls the root cause.
 */

static int compile_and_emit(const uint8_t *buf, size_t len,
                            int disable_neverallow, int multiple_decls)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	int rc = -1;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
		goto exit;

	/* cil_compile drives build_ast -> resolve_ast (reset path) -> post/verify */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* New route into the region: binary emit walks the AST (including
	 * classpermission nodes) through verification/emit code that the
	 * reset-only harnesses never reach. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);

	if (sepol_policydb_write(pdb, pf) != 0)
		goto exit;

	rc = 0;
exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return rc;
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

	/* ---- ANCHOR: feed the PoC bytes to the API exactly as the reference
	 * harness does (same construction, no prefix, no re-encoding). This keeps
	 * the recorded PoC a valid seed and reproduces the reset path, but we now
	 * continue into cil_build_policydb (the new route) whenever compile
	 * succeeds. */
	compile_and_emit(data, size, /*disable_neverallow=*/0, /*multiple_decls=*/0);

	/* ---- EXPLORE: a sibling container. Build a fixed CIL preamble that wraps
	 * the fuzzed bytes inside a (optional ...) block containing a class and an
	 * anonymous classpermission, matching the root-cause shaping (an anonymous
	 * classpermission in a disabled optional whose backing datum is freed).
	 * The fuzzed bytes are spliced in verbatim as the optional/class body so the
	 * fuzzer can mutate the controlling fields freely, and we compile this
	 * second variant with a different option set (disable_neverallow +
	 * multiple_decls) so verification/emit takes different branches. */
	{
		static const char pre[] =
			"(class cls (p))\n"
			"(classorder (cls))\n"
			"(optional opt_h5 (";
		static const char post[] =
			"\n(classpermission anon_h5)\n"
			"(classmapping cm_h5 anon_h5 (cls (p)))\n"
			"))\n";

		size_t plen = sizeof(pre) - 1;
		size_t qlen = sizeof(post) - 1;
		size_t total = plen + size + qlen;
		uint8_t *buf = (uint8_t *)malloc(total);
		if (buf) {
			memcpy(buf, pre, plen);
			memcpy(buf + plen, data, size);
			memcpy(buf + plen + size, post, qlen);
			compile_and_emit(buf, total,
					 /*disable_neverallow=*/1,
					 /*multiple_decls=*/1);
			free(buf);
		}
	}

	return 0;
}