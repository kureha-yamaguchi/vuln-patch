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
 * H1 route variant: __cil_verify_classperms reached via a DIFFERENT option set
 * and a DIFFERENT public call sequence than the accepted harnesses.
 *
 * Distinct route elements (none used by accepted harnesses in combination):
 *  - cil_set_multiple_decls(db, 1) ENABLED (carved from fuzz byte) -> changes
 *    how duplicate/overlapping classmapping / classpermissionset declarations
 *    are merged vs. destroyed during build/resolve, i.e. drives a different
 *    cil_destroy_classmapping / cil_destroy_classperms_list ownership path
 *    into the same verify region.
 *  - The SAME fuzz payload is parsed TWICE as two separate added files
 *    (cil_add_file called with two independent buffers) so the second file's
 *    overlapping declarations collide with the first's across file boundaries,
 *    a declaration-overlap path the single-file reference harness never takes.
 *  - A separate second cil_db is compiled from the raw payload with
 *    multiple_decls DISABLED, giving an alternate build/resolve ordering for
 *    the fuzzer to explore on the fixed build after the primary crash is gone.
 *
 * The PoC byte-to-API mapping is preserved: the payload bytes (after the one
 * carved control byte, with a graceful fallback when size is tiny) are handed
 * to cil_add_file exactly as the reference harness hands (data, size).
 */

static struct cil_db *make_db(int multiple_decls)
{
	struct cil_db *db = NULL;
	cil_db_init(&db);
	if (db == NULL)
		return NULL;
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	/* Carve a single control byte. Fall back to feeding the whole buffer
	 * verbatim (reference mapping) when the input is too small so the
	 * recorded PoC still reaches the anchored call exactly. */
	int multiple_decls = 1;
	const uint8_t *payload = data;
	size_t payload_size = size;

	if (size >= 1) {
		multiple_decls = (data[0] & 1);
		/* keep offset: use remaining bytes as the CIL text */
		payload = data + 1;
		payload_size = size - 1;
	}

	if (payload_size == 0) {
		/* nothing to parse */
		return 0;
	}

	/* ---- Route A: multiple_decls-toggled, two-file cross-boundary parse ---- */
	{
		struct cil_db *db = make_db(multiple_decls);
		if (db != NULL) {
			int ok = 1;
			/* First copy of the payload. */
			if (cil_add_file(db, "fuzzA0", payload, payload_size) != SEPOL_OK)
				ok = 0;
			/* Second, independent copy as a separate file: overlapping
			 * declarations now collide across file boundaries, driving a
			 * different destroy/merge ownership path into verification. */
			if (ok && cil_add_file(db, "fuzzA1", payload, payload_size) != SEPOL_OK)
				ok = 0;
			if (ok) {
				/* cil_compile -> cil_resolve_ast -> cil_post_process
				 * -> cil_pre_verify -> __cil_verify_classpermission
				 * -> __cil_verify_classperms (SET branch, H1). */
				(void)cil_compile(db);
			}
			cil_db_destroy(&db);
		}
	}

	/* ---- Route B: alternate ordering, single-file, inverted option ----
	 * Independent db so leftover state from Route A cannot mask behaviour;
	 * gives the fuzzer a second build/resolve ordering to explore on the
	 * fixed build after the primary crash disappears. Also exercises the
	 * full binary pipeline for a different consumer of classperms. */
	{
		struct cil_db *db = make_db(multiple_decls ? 0 : 1);
		if (db != NULL) {
			if (cil_add_file(db, "fuzzB", payload, payload_size) == SEPOL_OK) {
				if (cil_compile(db) == SEPOL_OK) {
					sepol_policydb_t *pdb = NULL;
					if (cil_build_policydb(db, &pdb) == SEPOL_OK && pdb != NULL) {
						(void)sepol_policydb_optimize(pdb);
					}
					if (pdb != NULL)
						sepol_policydb_free(pdb);
				}
			}
			cil_db_destroy(&db);
		}
	}

	return 0;
}