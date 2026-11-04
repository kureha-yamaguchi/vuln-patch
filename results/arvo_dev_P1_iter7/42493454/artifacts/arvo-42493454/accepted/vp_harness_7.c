#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H6: cil_destroy_classperms_set — anonymous/duplicate classmapping whose
 * classperms set is freed while still referenced by a map perm, leaving a
 * dangling pointer that __cil_verify_classperms later dereferences.
 *
 * Route divergence from the reference harness:
 *  - The reference harness compiles with a FIXED option set (multiple_decls=0,
 *    etc.). The lifetime of duplicate/re-declared classmappings (whose
 *    anonymous classperms sets are freed via cil_destroy_classmapping ->
 *    cil_destroy_classperms_list -> cil_destroy_classperms_set) is governed by
 *    cil_set_multiple_decls / cil_set_disable_neverallow / cil_set_mls, which
 *    decide whether a redeclared/anonymous classmapping is kept or torn down
 *    before cil_pre_verify runs.
 *  - We carve those option bits from the fuzz input so libFuzzer drives the
 *    FREE SITE's "no other structure still references this set" assumption
 *    through branches the reference harness never takes, while still feeding
 *    the ORIGINAL payload bytes to cil_add_file/cil_compile exactly as the
 *    reference harness does (so the recorded PoC remains a valid seed and
 *    reaches __cil_verify_classperms unchanged).
 *
 * The whole buffer is still handed to cil_add_file; the option bits are
 * derived non-destructively from a copy of the leading bytes, so no payload
 * bytes are consumed or re-encoded.
 */

static int do_compile(const uint8_t *data, size_t size,
                      int multiple_decls,
                      int disable_neverallow,
                      int disable_dontaudit,
                      int preserve_tunables,
                      int mls,
                      int handle_unknown)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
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
	cil_set_handle_unknown(db, handle_unknown);

	/* Exact byte-to-API mapping from the reference harness: the whole
	 * (data, size) buffer is the CIL source, no prefix consumed. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1;
	}

	/* Anchored call: drives the AST through build/resolve/pre-verify, i.e.
	 * into cil_pre_verify -> __cil_pre_verify_helper -> __cil_verify_map_class
	 * -> cil_symtab_map -> hashtab_map -> __verify_map_perm_classperms ->
	 * __cil_verify_classperms, reading cmp->classperms. */
	rc = cil_compile(db);
	if (rc != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1;
	}

	/* Still owns db->ast; continue into binary generation so the SAME parsed
	 * state is driven through post-db/binary paths that also read the
	 * classperms lists (sibling-adjacent evaluate path). */
	if (cil_build_policydb(db, &pdb) == SEPOL_OK && pdb != NULL) {
		sepol_policydb_free(pdb);
		pdb = NULL;
	}

	cil_db_destroy(&db);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* Carve option bits non-destructively from the leading bytes. These
	 * control whether duplicate/anonymous classmappings (and thus their
	 * anonymous classperms sets) are torn down before verification runs —
	 * the exact knob behind the H6 free-site assumption. We do NOT consume
	 * these bytes: the full buffer is still passed to cil_add_file, so the
	 * recorded PoC maps to the API unchanged. */
	uint8_t sel = data[0];
	int multiple_decls     = (sel & 0x01) ? 1 : 0;
	int disable_neverallow = (sel & 0x02) ? 1 : 0;
	int disable_dontaudit  = (sel & 0x04) ? 1 : 0;
	int preserve_tunables  = (sel & 0x08) ? 1 : 0;
	int mls                = (sel & 0x10) ? 1 : ((sel & 0x20) ? 0 : -1);
	int handle_unknown     = (sel & 0x40) ? SEPOL_DENY_UNKNOWN
	                                      : SEPOL_REJECT_UNKNOWN;

	/*
	 * First pass: the reference harness's option baseline (so the PoC seed
	 * reaches the anchored crash site on the vulnerable build immediately).
	 */
	(void)do_compile(data, size, 0, 0, 0, 0, -1, SEPOL_DENY_UNKNOWN);

	/*
	 * Second pass: fuzzer-controlled option state. multiple_decls=1 keeps
	 * re-declared classmappings live, changing which anonymous classperms
	 * sets cil_destroy_classperms_set frees and when — exercising the
	 * "no other structure references this set" assumption along a branch
	 * the reference harness never takes. On the FIXED build both passes run
	 * cleanly; on an incompletely-fixed build the second drives the free
	 * site through a new route.
	 */
	(void)do_compile(data, size,
	                 multiple_decls,
	                 disable_neverallow,
	                 disable_dontaudit,
	                 preserve_tunables,
	                 mls,
	                 handle_unknown);

	return 0;
}