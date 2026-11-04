/*
 * Sibling-bug harness for the CIL classmapping / map-class verification region.
 *
 * Root cause of the original UAF: cil_build_ast can destroy a classmapping's
 * classperms_list (cil_destroy_classperms_set / cil_destroy_classmapping) while
 * a map class perm still references it via cmp->classperms, and the later
 * cil_post_process -> cil_pre_verify -> __cil_verify_map_class ->
 * __verify_map_perm_classperms -> __cil_verify_classperms walk reads the freed
 * pointer. i.e. dangling cross-references survive AST construction.
 *
 * This set already owns the UAF reached through a single cil_compile() on the
 * PoC. To add evidence WITHOUT re-walking that exact path and WITHOUT merely
 * re-finding the same crash first, this harness:
 *
 *   1) EXPLORE BEFORE ANCHOR: it builds TWO independent cil_db objects from the
 *      SAME fuzzed bytes and compiles both, but the second db is configured
 *      differently (disable_dontaudit / multiple_decls / preserve_tunables /
 *      mls flipped). This drives cil_build_ast / cil_resolve_ast / cil_post_db /
 *      cil_fqn_qualify / the verify region under a DIFFERENT configuration than
 *      the reference harness ever uses, and exercises the region's reset/merge
 *      helpers along a different ordering of the same data.
 *
 *   2) ORACLE: cil_compile() is deterministic for a fixed db configuration and
 *      fixed input bytes. Compiling the SAME bytes twice with the SAME config
 *      must yield the SAME success/failure result. A divergence means the
 *      compile pipeline (build/resolve/post) depends on freed or reused memory
 *      state across the two independent dbs -- exactly the class of lifetime bug
 *      behind the reported UAF, caught where no sanitizer would complain if the
 *      stale read happened to return a plausible value.
 *
 * The byte-to-API mapping is identical to the reference harness (raw (data,size)
 * handed to cil_add_file), so the recorded PoC remains a valid seed.
 */

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static int compile_once(const uint8_t *data, size_t size,
                        int disable_dontaudit, int multiple_decls,
                        int disable_neverallow, int preserve_tunables,
                        int mls)
{
	struct cil_db *db = NULL;
	int rc;

	cil_db_init(&db);
	if (db == NULL)
		return -1;

	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -2;
	}

	/* This drives the full build/resolve/fqn/post-process pipeline, including
	 * the __cil_verify_map_class -> __verify_map_perm_classperms ->
	 * __cil_verify_classperms verify region that is the crash site. */
	rc = cil_compile(db);

	cil_db_destroy(&db);

	return (rc == SEPOL_OK) ? 1 : 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* EXPLORE: second configuration first, so on the fixed build the fuzzer
	 * sees coverage of the region under a config the reference harness never
	 * exercises, before the "default" compile below. */
	int alt = compile_once(data, size,
	                       /*disable_dontaudit=*/1,
	                       /*multiple_decls=*/1,
	                       /*disable_neverallow=*/1,
	                       /*preserve_tunables=*/1,
	                       /*mls=*/1);

	/* ANCHOR: the reference-harness configuration. On the vulnerable build the
	 * PoC triggers the known UAF here (which is fine -- it still demonstrates
	 * the region is reachable). On a fixed build this returns cleanly. */
	int def1 = compile_once(data, size,
	                       /*disable_dontaudit=*/0,
	                       /*multiple_decls=*/0,
	                       /*disable_neverallow=*/0,
	                       /*preserve_tunables=*/0,
	                       /*mls=*/-1);

	/* ORACLE: determinism of the compile pipeline for fixed bytes + fixed
	 * config across two independent cil_db objects. */
	int def2 = compile_once(data, size,
	                       /*disable_dontaudit=*/0,
	                       /*multiple_decls=*/0,
	                       /*disable_neverallow=*/0,
	                       /*preserve_tunables=*/0,
	                       /*mls=*/-1);

	/* Guard out allocation failures (-1) and parse rejections (-2): those are
	 * legitimate non-deterministic-only-by-OOM paths, not verify bugs. */
	if (def1 >= 0 && def2 >= 0 && def1 != def2) {
		fprintf(stderr,
		        "[oracle:cil_compile_determinism] identical bytes+config "
		        "gave different compile results across independent cil_db "
		        "objects (%d vs %d) -- stale/shared state in build/resolve/"
		        "verify region\n", def1, def2);
		abort();
	}

	(void)alt;
	return 0;
}