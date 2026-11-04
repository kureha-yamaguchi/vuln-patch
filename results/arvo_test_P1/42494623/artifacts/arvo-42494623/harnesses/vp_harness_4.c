#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a CIL db from the raw fuzz bytes and run the full compile pipeline,
 * which internally drives cil_resolve_ast -> cil_reset_ast -> __cil_reset_node
 * -> cil_reset_classmapping/classpermission (the crash region) whenever an
 * optional block is disabled during resolution and a re-resolve is required.
 *
 * Returns the compiled cil_db (or NULL). Caller must cil_db_destroy it. */
static struct cil_db *compile_from_bytes(const uint8_t *data, size_t size,
                                         int mls, int multiple_decls,
                                         int *ok_out)
{
	struct cil_db *db = NULL;

	if (ok_out)
		*ok_out = 0;

	cil_db_init(&db);
	if (db == NULL)
		return NULL;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		return db;

	/* This is the anchored call: cil_compile -> cil_resolve_ast ->
	 * cil_reset_ast -> cil_tree_walk -> __cil_reset_node ->
	 * cil_reset_classmapping -> cil_reset_classperms_list ->
	 * cil_reset_classperms_set -> cil_reset_classpermission. */
	if (cil_compile(db) != SEPOL_OK)
		return db;

	if (ok_out)
		*ok_out = 1;
	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0 || size > (1u << 20))
		return 0;

	/* Carve a couple of config knobs from the tail so mutations can vary the
	 * resolve/reset flavor combinations, while the bulk of the bytes stays a
	 * valid CIL document for the seed PoC (which is passed verbatim via
	 * cil_add_file, exactly like the reference harness). */
	int mls = -1;
	int multiple_decls = 0;

	/* Use a derived bit for config, but do NOT alter the payload bytes
	 * handed to the parser: pass the full (data, size) unchanged. */
	multiple_decls = (int)(data[size - 1] & 1u);

	int ok1 = 0;
	struct cil_db *db1 = compile_from_bytes(data, size, mls, multiple_decls, &ok1);

	/* NEW ROUTE: on successful compile, drive the resolved AST through
	 * cil_write_policy_conf (a public entry point not used to reach this
	 * region by the anchored harness) to a memory stream, and run it twice
	 * for an idempotence (metamorphic) check on the textual policy output.
	 * Any correct implementation must produce identical policy.conf text for
	 * the same compiled db across repeated serialisations. */
	if (ok1 && db1 != NULL) {
		char *buf1 = NULL, *buf2 = NULL;
		size_t len1 = 0, len2 = 0;
		FILE *m1 = open_memstream(&buf1, &len1);
		FILE *m2 = open_memstream(&buf2, &len2);

		int w1 = -1, w2 = -1;
		if (m1 != NULL)
			w1 = cil_write_policy_conf(m1, db1);
		if (m1 != NULL)
			fclose(m1);
		if (m2 != NULL)
			w2 = cil_write_policy_conf(m2, db1);
		if (m2 != NULL)
			fclose(m2);

		if (w1 == SEPOL_OK && w2 == SEPOL_OK &&
		    buf1 != NULL && buf2 != NULL) {
			if (len1 != len2 || memcmp(buf1, buf2, len1) != 0) {
				fprintf(stderr,
				    "[oracle:policyconf_idempotence] "
				    "cil_write_policy_conf produced differing "
				    "output for identical compiled db\n");
				free(buf1);
				free(buf2);
				cil_db_destroy(&db1);
				abort();
			}
		}

		free(buf1);
		free(buf2);
	}

	cil_db_destroy(&db1);

	/* SECOND ROUTE / re-entrant use: parse and compile the SAME bytes again
	 * into an independent db, with the opposite multiple_decls setting, so
	 * the optional-disable reset path (cil_reset_ast over the classmapping /
	 * classpermission nodes) runs again against a differently-ordered heap
	 * layout. If the dangling-reference reset is order-sensitive, this
	 * exercises a sibling allocation pattern of the same root cause. */
	int ok2 = 0;
	struct cil_db *db2 = compile_from_bytes(data, size, mls,
	                                        multiple_decls ? 0 : 1, &ok2);

	if (ok2 && db2 != NULL) {
		/* Push the second compiled db through binary policy generation,
		 * another public region that walks the (possibly reset) AST. */
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db2, &pdb) == SEPOL_OK) {
			(void)sepol_policydb_optimize(pdb);
		}
		sepol_policydb_free(pdb);
	}

	cil_db_destroy(&db2);

	return 0;
}