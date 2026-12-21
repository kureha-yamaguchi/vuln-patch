#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int log_initialized;
	static const char declaration[] = "(classpermission ";
	struct cil_db *db = NULL;
	char *prelude = NULL;
	size_t name_start = 0, name_len = 0;
	int found = 0;

	if (size > 65536)
		return 0;

	if (!log_initialized) {
		cil_set_log_level(CIL_ERR);
		log_initialized = 1;
	}

	/* Find the set name in the fuzzed CIL, rather than fixing it to the
	 * recorded PoC's name. The original bytes are still added unchanged. */
	for (size_t i = 0; i + sizeof(declaration) - 1 <= size; ++i) {
		if (memcmp(data + i, declaration, sizeof(declaration) - 1) != 0)
			continue;

		name_start = i + sizeof(declaration) - 1;
		size_t end = name_start;
		while (end < size && data[end] != ')' && data[end] != '(' &&
		       data[end] != ' ' && data[end] != '\t' &&
		       data[end] != '\r' && data[end] != '\n' &&
		       data[end] != '\0')
			++end;
		name_len = end - name_start;
		found = name_len != 0;
		break;
	}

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

	if (found) {
		unsigned int b0 = size > 0 ? data[0] : 0;
		unsigned int b1 = size > 1 ? data[1] : 0;
		unsigned int b2 = size > 2 ? data[2] : 0;
		unsigned int b3 = size > 3 ? data[3] : 0;
		char type_name[32];
		int written;

		/* Put a surviving direct set reference ahead of the optional
		 * declarations in the raw input. On an optional-disabling retry,
		 * this reaches set resolution and the AV-rule reset path before
		 * the recorded classmapping reset path. */
		snprintf(type_name, sizeof(type_name), "fz_%02x%02x%02x%02x",
			 b0, b1, b2, b3);
		prelude = malloc(name_len + 128);
		if (prelude == NULL)
			goto out;

		written = snprintf(prelude, name_len + 128,
				   "(type %s)(allow %s %s %.*s)",
				   type_name, type_name, type_name,
				   (int)name_len, (const char *)data + name_start);
		if (written < 0 || (size_t)written >= name_len + 128)
			goto out;
		if (cil_add_file(db, "direct-set-reference", prelude,
				 (size_t)written) != SEPOL_OK)
			goto out;
	}

	if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
		(void)cil_compile(db);

out:
	cil_db_destroy(&db);
	free(prelude);
	return 0;
}