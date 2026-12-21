#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static uint32_t input_word(const uint8_t *data, size_t size, size_t offset)
{
	uint32_t value = 0;
	size_t i;

	for (i = 0; i < 4; i++) {
		value <<= 8;
		if (offset + i < size)
			value |= data[offset + i];
	}
	return value;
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
	struct cil_db *anchor = NULL;
	struct cil_db *variant = NULL;
	char source[1024];
	char set_name[16], reference[16];
	uint32_t map_id, perm_id, set_id, missing_id, alternate_id;
	int length;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size > 65536)
		return 0;

	/*
	 * Preserve the reference target's exact bytes-to-API mapping for the
	 * recorded seed. Compile this database only after exercising the
	 * map-permission variant below.
	 */
	init_db(&anchor);
	if (cil_add_file(anchor, "fuzz", data, size) != SEPOL_OK)
		goto out;

	map_id = input_word(data, size, 0);
	perm_id = input_word(data, size, 4);
	set_id = input_word(data, size, 8);
	missing_id = input_word(data, size, 12);
	alternate_id = input_word(data, size, 20);

	snprintf(set_name, sizeof(set_name), "s%08x", set_id);
	if (size > 16 && (data[16] & 0x80))
		snprintf(reference, sizeof(reference), "s%08x", alternate_id);
	else
		snprintf(reference, sizeof(reference), "%s", set_name);

	/*
	 * The classmap and its map permission survive outside both optionals.
	 * Resolution can append the outer classmapping's set entry to that
	 * permission before the unresolved allow disables the inner optional
	 * containing the set's target. Reset must then visit CIL_MAP_PERM.
	 */
	length = snprintf(
		source, sizeof(source),
		"(class file (read))"
		"(classorder (file))"
		"(classmap m%08x (p%08x))"
		"(optional outer"
		"  (optional inner"
		"    (classpermission %s)"
		"    (classpermissionset %s (file (read)))"
		"    (allow missing%08x missing%08x (file (read)))"
		"  )"
		"  (classmapping m%08x p%08x (%s))"
		")",
		map_id, perm_id, set_name, set_name,
		missing_id, missing_id, map_id, perm_id, reference);

	if (length > 0 && (size_t)length < sizeof(source)) {
		init_db(&variant);
		if (cil_add_file(variant, "map-permission", source,
				 (size_t)length) == SEPOL_OK)
			(void)cil_compile(variant);
		cil_db_destroy(&variant);
	}

	(void)cil_compile(anchor);

out:
	cil_db_destroy(&variant);
	cil_db_destroy(&anchor);
	return 0;
}