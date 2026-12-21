#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static uint8_t field(const uint8_t *data, size_t size, size_t index)
{
	return index < size ? data[index] : 0;
}

static void init_db(struct cil_db **db)
{
	cil_db_init(db);
	cil_set_disable_dontaudit(*db, 0);
	cil_set_multiple_decls(*db, 0);
	cil_set_disable_neverallow(*db, 0);
	cil_set_preserve_tunables(*db, 0);
	cil_set_mls(*db, -1);
	cil_set_target_platform(*db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(*db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(*db, 0);
}

static void compile_generated(const char *text, size_t length)
{
	struct cil_db *db = NULL;

	init_db(&db);
	if (cil_add_file(db, "generated", (const uint8_t *)text, length) == SEPOL_OK)
		(void)cil_compile(db);
	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	char macro_input[256];
	char variant[1024];
	char mapping[160];
	char map_decl[96];
	char reference[16];
	int n, mapping_n, map_n;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	/*
	 * Exercise macro expansion, and thus the AST-copy route, before the
	 * anchored compilation. The byte-derived identifier keeps this route
	 * dependent on the current input rather than on a replayed policy.
	 */
	n = snprintf(macro_input, sizeof(macro_input),
		     "(macro expand%02x () (type copied%02x))"
		     "(call expand%02x)",
		     field(data, size, 1), field(data, size, 2),
		     field(data, size, 1));
	if (n > 0 && (size_t)n < sizeof(macro_input))
		compile_generated(macro_input, (size_t)n);

	/*
	 * Explore a surviving classmap permission separately. The mapping
	 * references a permission set declared in an inner optional; an
	 * unresolved type can disable that optional after resolution has
	 * populated aliases. Input bytes select names, reference matching,
	 * mapping expansion, and declaration order.
	 */
	if (field(data, size, 0) & 1) {
		unsigned int map_id = field(data, size, 3);
		unsigned int perm_id = field(data, size, 4);
		unsigned int set_id = field(data, size, 7);

		if (field(data, size, 2) & 1)
			snprintf(reference, sizeof(reference), "c%02x",
				 field(data, size, 8));
		else
			snprintf(reference, sizeof(reference), "c%02x", set_id);

		mapping_n = snprintf(mapping, sizeof(mapping),
				     "(classmapping m%02x p%02x (%s))",
				     map_id, perm_id, reference);
		map_n = snprintf(map_decl, sizeof(map_decl),
				 "(classmap m%02x (p%02x))",
				 map_id, perm_id);

		if (mapping_n > 0 && (size_t)mapping_n < sizeof(mapping) &&
		    map_n > 0 && (size_t)map_n < sizeof(map_decl)) {
			const char *before = (field(data, size, 5) & 1)
					     ? map_decl : "";
			const char *after = (field(data, size, 5) & 1)
					    ? "" : map_decl;
			const char *entry = (field(data, size, 6) & 1)
					    ? "(call copiedmapping)" : mapping;

			n = snprintf(variant, sizeof(variant),
				     "(class file (read))"
				     "(classorder (file))"
				     "%s"
				     "(macro copiedmapping () %s)"
				     "(optional outer"
				       "(optional inner"
				         "(classpermission c%02x)"
				         "(classpermissionset c%02x "
				           "(file (read)))"
				         "(allow absent%02x absent%02x "
				           "(file (read)))"
				       ")"
				       "%s"
				     ")"
				     "%s",
				     before, mapping, set_id, set_id,
				     field(data, size, 9),
				     field(data, size, 9),
				     entry, after);
			if (n > 0 && (size_t)n < sizeof(variant))
				compile_generated(variant, (size_t)n);
		}
	}

	/* Preserve the reference target's exact raw-byte API mapping. */
	init_db(&db);
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;
	if (cil_compile(db) != SEPOL_OK)
		goto exit;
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
	(void)sepol_policydb_write(pdb, pf);

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}