#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H2: cil_reset_classperms_set (SET branch of cil_reset_classperms_list).
 *
 * Root cause: when an anonymous/declared classpermission living inside an
 * (optional ...) block is disabled and destroyed during cil_resolve_ast, any
 * classperms_set whose ->set was resolved to that classpermission (and the
 * classmapping / classpermissionset list items referencing it) are left
 * dangling.  cil_reset_ast then walks the AST and cil_reset_classperms_set
 * reads cp_set->set unconditionally, dereferencing freed memory.
 *
 * Anchor: feed (data, size) to cil_add_file + cil_compile EXACTLY like the
 * reference harness so the recorded PoC remains a valid seed.
 *
 * Explore: build a second CIL dialect container in-harness that exercises the
 * CIL_CLASSPERMS_SET branch (named classpermissionset referenced from a
 * classmap inside a disabled optional), splicing fuzz bytes into the field that
 * matters, so the fuzzer starts inside the right branch.
 */

static void run_compile(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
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

	/* This is the path that runs cil_resolve_ast -> (optional disabled) ->
	 * cil_reset_ast -> cil_reset_classperms_set. */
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
	cil_set_log_level(CIL_ERR);

	/* ---- ANCHOR ----
	 * Byte-for-byte identical mapping to the reference harness: the recorded
	 * PoC must reach cil_add_file with exactly (data, size).
	 */
	run_compile(data, size);

	/* ---- EXPLORE (H2) ----
	 * Build a classperms_set (SET flavor) container and splice fuzz bytes into
	 * the names that feed the resolution.  We force the structure that drives
	 * cil_reset_classperms_list down the CIL_CLASSPERMS_SET branch:
	 *
	 *   (class CLS (PERM))
	 *   (classpermissionset CPS (CLS (PERM)))   <- named set referenced below
	 *   (optional O1 (optional O2
	 *       (classpermission ANON)              <- lives in disabled optional
	 *       (classmap M (M1))
	 *       (classmapping M M1 CPS)             <- references the SET
	 *       (boolean B false)
	 *       (booleanif B (true (...)))          <- triggers optional disable
	 *   ))
	 *
	 * We derive a few identifier bytes from the fuzz input so libFuzzer can
	 * mutate the controlling field(s) and discover variants, but we never clamp
	 * them to "safe" values.
	 */
	if (size >= 4) {
		/* Carve an identifier fragment from the fuzz bytes. */
		char id[9];
		size_t i;
		for (i = 0; i < 8 && i < size; i++) {
			uint8_t c = data[i];
			/* map to a CIL-legal identifier char range, but keep variety */
			if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			    (c >= '0' && c <= '9') || c == '_')
				id[i] = (char)c;
			else
				id[i] = 'a' + (c % 26);
		}
		id[i] = '\0';
		if (i == 0) {
			id[0] = 'x';
			id[1] = '\0';
		}

		/* Assemble the explore container. */
		char buf[1024];
		int n = snprintf(buf, sizeof(buf),
			"(class c0 (p0))"
			"(classpermissionset cps0 (c0 (p0)))"
			"(sid sid0)"
			"(sidorder (sid0))"
			"(optional opt_%s"
			"  (optional opt_inner"
			"    (classpermission %s)"
			"    (classmap cm0 (mp0))"
			"    (classmapping cm0 mp0 cps0)"
			"    (boolean b0 false)"
			"    (booleanif b0 (true (allow c0 c0 (c0 (p0)))))"
			"  )"
			")"
			"(class c0b (p0b))"
			"(classpermissionset cps1 (c0b (p0b)))"
			"(optional opt_two"
			"  (classmap cm1 (mp1))"
			"  (classmapping cm1 mp1 cps1)"
			")",
			id, id);

		if (n > 0 && (size_t)n < sizeof(buf))
			run_compile((const uint8_t *)buf, (size_t)n);
	}

	return 0;
}