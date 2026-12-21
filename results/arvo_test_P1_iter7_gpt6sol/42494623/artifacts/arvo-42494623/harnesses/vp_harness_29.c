#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Copy the classpermission name from the input without changing the input
 * passed to cil_add_file. The added classpermissionset is placed before the
 * input's AST nodes so its direct set reference is visited first on reset.
 */
static size_t classpermission_name(const uint8_t *data, size_t size,
                                   const uint8_t **name)
{
	static const char keyword[] = "(classpermission";
	size_t i;

	for (i = 0; i + sizeof(keyword) - 1 < size; i++) {
		size_t start, end;

		if (memcmp(data + i, keyword, sizeof(keyword) - 1) != 0)
			continue;

		start = i + sizeof(keyword) - 1;
		if (data[start] != ' ' && data[start] != '\t' &&
		    data[start] != '\n' && data[start] != '\r')
			continue;

		while (start < size &&
		       (data[start] == ' ' || data[start] == '\t' ||
		        data[start] == '\n' || data[start] == '\r'))
			start++;

		end = start;
		while (end < size && data[end] != 0 &&
		       data[end] != '(' && data[end] != ')' &&
		       data[end] != ' ' && data[end] != '\t' &&
		       data[end] != '\n' && data[end] != '\r')
			end++;

		if (end > start && end - start <= 256) {
			*name = data + start;
			return end - start;
		}
	}

	return 0;
}

static int compile_input(const uint8_t *data, size_t size,
                         const char *prelude, size_t prelude_size)
{
	struct cil_db *db = NULL;
	int rc = -1;

	cil_db_init(&db);
	if (db == NULL)
		return rc;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (prelude != NULL &&
	    cil_add_file(db, "direct-set-reference",
	                 (const uint8_t *)prelude, prelude_size) != SEPOL_OK)
		goto out;

	/* Preserve the reference harness's exact bytes-to-API mapping. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto out;

	rc = cil_compile(db);
out:
	cil_db_destroy(&db);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int log_initialized;
	static const char before[] = "(classpermissionset h5_survivor (";
	static const char after[] = "))\n(classpermission h5_survivor)\n";
	const uint8_t *name = NULL;
	size_t name_size, prelude_size;
	char *prelude;

	if (!log_initialized) {
		cil_set_log_level(CIL_ERR);
		log_initialized = 1;
	}

	if (size > 65536)
		return 0;

	name_size = classpermission_name(data, size, &name);
	if (name_size == 0) {
		compile_input(data, size, NULL, 0);
		return 0;
	}

	prelude_size = sizeof(before) - 1 + name_size + sizeof(after) - 1;
	prelude = malloc(prelude_size + 1);
	if (prelude == NULL)
		return 0;

	memcpy(prelude, before, sizeof(before) - 1);
	memcpy(prelude + sizeof(before) - 1, name, name_size);
	memcpy(prelude + sizeof(before) - 1 + name_size, after,
	       sizeof(after) - 1);
	prelude[prelude_size] = '\0';

	/*
	 * This surviving classpermissionset directly references the
	 * input-declared classpermission. Compile it with the unchanged input
	 * before attempting the unmodified reference route.
	 */
	if (compile_input(data, size, prelude, prelude_size) != SEPOL_OK)
		compile_input(data, size, NULL, 0);

	free(prelude);
	return 0;
}