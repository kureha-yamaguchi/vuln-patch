#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Declared in the supplied libsepol source excerpt. */
extern int cil_post_process(struct cil_db *db);

static void make_name(char *out, size_t capacity, const char *prefix,
                      const uint8_t *data, size_t offset)
{
	snprintf(out, capacity, "%s%02x%02x", prefix,
	         (unsigned)data[offset], (unsigned)data[offset + 1]);
}

static void configure_db(struct cil_db *db)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	struct cil_db *db = NULL;
	char map[32], perm[32], cp[32], macro[32];
	char outer[32], inner[32], missing[32];
	char source[1024];
	int length;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}
	if (size < 16 || size > 16384)
		return 0;

	make_name(map, sizeof(map), "map_", data, 0);
	make_name(perm, sizeof(perm), "perm_", data, 2);
	make_name(cp, sizeof(cp), "cp_", data, 4);
	make_name(macro, sizeof(macro), "macro_", data, 6);
	make_name(outer, sizeof(outer), "outer_", data, 8);
	make_name(inner, sizeof(inner), "inner_", data, 10);
	make_name(missing, sizeof(missing), "missing_", data, 12);

	/*
	 * First expand a valid macro containing a classmapping. This drives
	 * cil_copy_ast/cil_copy_classmapping before the anchored input can
	 * trigger resolution reset. Post-process the resulting compiled AST
	 * through a separate entry point as well.
	 */
	length = snprintf(source, sizeof(source),
	                  "(class fuzz_file (read))"
	                  "(classorder (fuzz_file))"
	                  "(classmap %s (%s))"
	                  "(classpermission %s)"
	                  "(classpermissionset %s (fuzz_file (read)))"
	                  "(macro %s () (classmapping %s %s %s))"
	                  "(optional %s (call %s))",
	                  map, perm, cp, cp, macro, map, perm, cp,
	                  outer, macro);
	if (length > 0 && (size_t)length < sizeof(source)) {
		cil_db_init(&db);
		configure_db(db);
		if (cil_add_file(db, "macro-valid", source, (size_t)length) == SEPOL_OK &&
		    cil_compile(db) == SEPOL_OK)
			(void)cil_post_process(db);
		cil_db_destroy(&db);
	}

	/*
	 * Mutations can put the classpermission in an optional that is
	 * disabled by an unresolved reference. The mapping is copied from
	 * the macro into the surviving enclosing optional.
	 */
	if (data[14] & 1) {
		length = snprintf(source, sizeof(source),
		                  "(class fuzz_file (read))"
		                  "(classorder (fuzz_file))"
		                  "(classmap %s (%s))"
		                  "(macro %s () (classmapping %s %s %s))"
		                  "(optional %s "
		                  "  (optional %s "
		                  "    (classpermission %s)"
		                  "    (classpermissionset %s (fuzz_file (read)))"
		                  "    (allow %s %s (fuzz_file (read))))"
		                  "  (call %s))",
		                  map, perm, macro, map, perm, cp,
		                  outer, inner, cp, cp, missing, missing, macro);
		if (length > 0 && (size_t)length < sizeof(source)) {
			cil_db_init(&db);
			configure_db(db);
			if (cil_add_file(db, "macro-pruned", source,
			                 (size_t)length) == SEPOL_OK)
				(void)cil_compile(db);
			cil_db_destroy(&db);
		}
	}

	/* Preserve the reference harness's exact bytes-to-API mapping. */
	cil_db_init(&db);
	configure_db(db);
	if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
		(void)cil_compile(db);
	cil_db_destroy(&db);
	return 0;
}