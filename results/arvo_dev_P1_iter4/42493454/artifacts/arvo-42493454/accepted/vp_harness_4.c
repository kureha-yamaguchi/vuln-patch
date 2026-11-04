#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Run the full compile/post/build pipeline on a CIL buffer exactly the way
 * the reference harness does, so the recorded PoC (fed verbatim as the first
 * "pass") still reaches __cil_verify_classperms / __cil_verify_map_class via
 * cil_compile -> cil_post_process -> cil_pre_verify. */
static void run_pipeline(const uint8_t *buf, size_t len)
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
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* We don't need to go all the way to binary output for the pre_verify
	 * route, but doing it mirrors the reference harness and exercises
	 * cil_post_db / cil_post_verify too. */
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

	/* ---- PASS 1: anchor ----
	 * Feed the fuzz bytes to the API with the EXACT byte-to-API mapping of
	 * the reference harness. This keeps the recorded PoC a valid seed: the
	 * PoC alone, fed verbatim, drives cil_compile into the pre-verify walk
	 * that reaches __cil_verify_classperms. */
	run_pipeline(data, size);

	/* ---- PASS 2: H3 explore (map class with multiple map perms) ----
	 * Build the variant container in the harness: emit the fixed CIL
	 * scaffold (sid/sidorder/class/classmap with multiple map perms) that
	 * makes the library take the CIL_MAP_CLASS branch in
	 * __cil_pre_verify_helper -> __cil_verify_map_class, and splice the raw
	 * fuzz bytes into the classmapping body (the field the root-cause
	 * statement says controls the perm's classperms list that can dangle).
	 *
	 * The fuzzer owns the classmapping target text, so it can drive the
	 * map perm's classperms into inconsistent / partial / duplicate shapes
	 * reached via a different map-class statement than the PoC uses. */
	{
		static const char head[] =
			"(sid SID)\n"
			"(sidorder (SID))\n"
			"(class base (p))\n"
			"(classorder (base))\n"
			"(classmap mc (mp1 mp2 mp3))\n"
			"(classmapping mc mp1 (base (p)))\n"
			"(classmapping mc mp2 ";
		static const char tail[] =
			")\n"
			"(classmapping mc mp3 (base (p)))\n";

		size_t total = (sizeof(head) - 1) + size + (sizeof(tail) - 1);
		char *mixed = (char *)malloc(total + 1);
		if (mixed != NULL) {
			size_t off = 0;
			memcpy(mixed + off, head, sizeof(head) - 1);
			off += sizeof(head) - 1;
			memcpy(mixed + off, data, size);
			off += size;
			memcpy(mixed + off, tail, sizeof(tail) - 1);
			off += sizeof(tail) - 1;
			mixed[off] = '\0';

			run_pipeline((const uint8_t *)mixed, off);
			free(mixed);
		}
	}

	return 0;
}