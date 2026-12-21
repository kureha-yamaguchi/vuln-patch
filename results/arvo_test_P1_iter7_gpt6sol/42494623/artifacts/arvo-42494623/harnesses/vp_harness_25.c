#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Find a classpermission declaration in the unmodified CIL input. Use its
 * name in a separate, surviving classmapping and classpermissionset. The
 * original bytes are still passed unchanged to cil_add_file.
 */
static int classpermission_name(const uint8_t *data, size_t size,
                                char *name, size_t capacity)
{
	static const char marker[] = "(classpermission ";
	size_t i, j;

	for (i = 0; i + sizeof(marker) - 1 < size; i++) {
		if (memcmp(data + i, marker, sizeof(marker) - 1) != 0)
			continue;

		i += sizeof(marker) - 1;
		for (j = 0; i < size && j + 1 < capacity; i++) {
			uint8_t c = data[i];
			if (!((c >= 'a' && c <= 'z') ||
			      (c >= 'A' && c <= 'Z') ||
			      (c >= '0' && c <= '9') || c == '_'))
				break;
			name[j++] = (char)c;
		}
		if (j != 0 && i < size && data[i] == ')') {
			name[j] = '\0';
			return 1;
		}
		return 0;
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	struct cil_db *db = NULL;
	char target[96];
	char prelude[512];
	int length;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}
	if (size > 16384)
		return 0;

	cil_db_init(&db);
	if (db == NULL)
		return 0;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (classpermission_name(data, size, target, sizeof(target))) {
		/*
		 * The map permission borrows the entry resolved from the
		 * classmapping. Both it and the earlier, surviving set refer
		 * to a classpermission declared by the fuzzed input, which
		 * may subsequently lose its enclosing optional block.
		 */
		length = snprintf(prelude, sizeof(prelude),
			"(classpermission zz_fuzz_holder)\n"
			"(classpermissionset zz_fuzz_holder (%s))\n"
			"(classmap zz_fuzz_map (zz_fuzz_perm))\n"
			"(classmapping zz_fuzz_map zz_fuzz_perm (%s))\n",
			target, target);
		if (length > 0 && (size_t)length < sizeof(prelude) &&
		    cil_add_file(db, "alias-prelude",
				 (const uint8_t *)prelude,
				 (size_t)length) != SEPOL_OK)
			goto exit;
	}

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	(void)cil_compile(db);

exit:
	cil_db_destroy(&db);
	return 0;
}