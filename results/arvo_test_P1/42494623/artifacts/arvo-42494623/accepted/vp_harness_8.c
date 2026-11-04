#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Sibling-route harness for the heap-use-after-free in cil_reset_classpermission.
 *
 * Root cause: when cil_resolve_ast disables an optional block, it destroys the
 * declarations inside it (cil_destroy_classpermission etc. via
 * cil_tree_children_destroy) but other AST nodes (classmapping / classpermset /
 * avrule constraints) still hold classperms references that point into the freed
 * classpermission. The subsequent cil_reset_ast() walk then dereferences the
 * dangling cp->classperms.
 *
 * The anchored call is cil_compile(), exactly as the reference harness. To open
 * a NEW ROUTE this harness also drives the SAME parsed bytes through a SECOND,
 * independent compilation of a FRESH db (re-entrant use with a differently
 * configured db), and - when the first compile succeeds - exercises the
 * post-compile string export entry points (cil_write_policy_conf,
 * cil_filecons_to_string, ...) which no accepted harness reaches along with a
 * freshly-parsed optional-heavy input. This keeps the vulnerable crash site
 * reachable while adding project functions not in the covered set.
 */

static struct cil_db *build_db(const uint8_t *data, size_t size,
                               int multiple_decls, int preserve_tunables)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return NULL;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}

	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/*
	 * Route A: anchored path - compile the PoC bytes exactly as the
	 * reference harness does. This reaches the known crash site through
	 * cil_compile -> cil_resolve_ast -> cil_reset_ast when an optional
	 * block carrying classpermission/classmapping references is disabled.
	 */
	struct cil_db *db = build_db(data, size, 0, 0);
	if (db != NULL) {
		if (cil_compile(db) == SEPOL_OK) {
			/*
			 * Post-compile export entry points - new route into the
			 * region for inputs that survive resolution. These walk
			 * the (possibly reset/re-resolved) AST again.
			 */
			char *out = NULL;
			size_t outlen = 0;

			if (cil_filecons_to_string(db, &out, &outlen) == SEPOL_OK)
				free(out);
			out = NULL;

			if (cil_selinuxusers_to_string(db, &out, &outlen) == SEPOL_OK)
				free(out);
			out = NULL;

			if (cil_userprefixes_to_string(db, &out, &outlen) == SEPOL_OK)
				free(out);
			out = NULL;

			FILE *dev_null = fopen("/dev/null", "w");
			if (dev_null != NULL) {
				cil_write_policy_conf(dev_null, db);
				fclose(dev_null);
			}
		}
		cil_db_destroy(&db);
	}

	/*
	 * Route B: re-entrant / differently-configured recompile of the SAME
	 * bytes on a fresh db with multiple_decls and preserve_tunables toggled.
	 * This exercises a different resolution path (tunables are not folded to
	 * booleans, so optional-disabling interacts differently) over the same
	 * optional/classmapping structures that back the root-cause dangling
	 * reference - a distinct way of driving cil_reset_ast.
	 */
	struct cil_db *db2 = build_db(data, size, 1, 1);
	if (db2 != NULL) {
		(void)cil_compile(db2);
		cil_db_destroy(&db2);
	}

	return 0;
}