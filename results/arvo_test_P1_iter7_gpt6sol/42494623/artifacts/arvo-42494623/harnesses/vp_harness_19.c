#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void make_name(char *out, const char *prefix,
                      const uint8_t *data, size_t size, size_t offset)
{
	static const char hex[] = "0123456789abcdef";
	size_t n = strlen(prefix);
	size_t i;

	memcpy(out, prefix, n);
	for (i = 0; i < 3; ++i) {
		uint8_t b = offset + i < size ? data[offset + i] : 0;
		out[n++] = hex[b >> 4];
		out[n++] = hex[b & 15];
	}
	out[n] = '\0';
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	struct cil_db *db = NULL;
	char map[32], perm[32], cp[32], outer[32], inner[32];
	char source[2048];
	const char *unresolved;
	const char *set_reference;
	const char *mapping_reference;
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}
	if (size > 65536)
		return 0;

	/*
	 * First exercise classmapping resolution with a map permission that
	 * outlives a nested optional. Hex-encoded bytes keep every identifier
	 * syntactically valid while preserving all values of the chosen bytes.
	 */
	make_name(map, "fuzz_map_", data, size, 0);
	make_name(perm, "fuzz_perm_", data, size, 3);
	make_name(cp, "fuzz_cp_", data, size, 6);
	make_name(outer, "fuzz_outer_", data, size, 9);
	make_name(inner, "fuzz_inner_", data, size, 12);

	unresolved = size > 18 && (data[18] & 1)
		? "fuzz_missing_type" : "fuzz_known_type";
	set_reference = size > 20 && (data[20] & 1)
		? cp : "fuzz_missing_cp";
	mapping_reference = size > 21 && (data[21] & 1)
		? "fuzz_missing_perm" : perm;

	if (size > 12 && (data[12] & 1)) {
		/* The mapping survives removal of the set's optional. */
		n = snprintf(source, sizeof(source),
			"(class file (read))"
			"(classorder (file))"
			"(type fuzz_known_type)"
			"(classmap %s (%s))"
			"(optional %s"
			" (classmapping %s %s (%s))"
			" (optional %s"
			"  (classpermission %s)"
			"  (classpermissionset %s (file (read)))"
			"  (classmapping %s %s (%s))"
			"  (allow %s fuzz_known_type (file (read)))"
			" ))",
			map, perm, outer, map, mapping_reference,
			set_reference, inner, cp, cp, map, perm, cp,
			unresolved);
	} else {
		/* The map permission survives removal of its source mapping. */
		n = snprintf(source, sizeof(source),
			"(class file (read))"
			"(classorder (file))"
			"(type fuzz_known_type)"
			"(classmap %s (%s))"
			"(optional %s"
			" (classpermission %s)"
			" (classpermissionset %s (file (read)))"
			" (optional %s"
			"  (classmapping %s %s (%s))"
			"  (allow %s fuzz_known_type (file (read)))"
			" ))",
			map, perm, outer, cp, cp, inner, map,
			mapping_reference, set_reference, unresolved);
	}

	if (n > 0 && (size_t)n < sizeof(source)) {
		init_db(&db);
		if (db != NULL) {
			if (cil_add_file(db, "mapping-variant",
					 (const uint8_t *)source, (size_t)n) == SEPOL_OK)
				(void)cil_compile(db);
			cil_db_destroy(&db);
		}
	}

	/* Preserve the reference harness's exact bytes-to-API mapping for the
	 * recorded PoC, after the independent classmapping route has run. */
	init_db(&db);
	if (db != NULL) {
		if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
			(void)cil_compile(db);
		cil_db_destroy(&db);
	}
	return 0;
}