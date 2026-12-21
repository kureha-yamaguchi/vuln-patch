#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void compile_cil(const uint8_t *text, size_t length)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", text, length) == SEPOL_OK)
		(void)cil_compile(db);

	cil_db_destroy(&db);
}

static int is_separator(uint8_t c)
{
	return c == '(' || c == ')' || c == ' ' || c == '\t' ||
	       c == '\r' || c == '\n' || c == '\0';
}

/* Take the reference from the input's classpermission declaration. */
static int find_classpermission(const uint8_t *data, size_t size,
				size_t *start, size_t *length)
{
	static const char keyword[] = "(classpermission";
	size_t i, j;

	for (i = 0; i + sizeof(keyword) - 1 < size; i++) {
		if (memcmp(data + i, keyword, sizeof(keyword) - 1) != 0)
			continue;

		j = i + sizeof(keyword) - 1;
		if (data[j] != ' ' && data[j] != '\t' &&
		    data[j] != '\r' && data[j] != '\n')
			continue;
		while (j < size && (data[j] == ' ' || data[j] == '\t' ||
				    data[j] == '\r' || data[j] == '\n'))
			j++;

		*start = j;
		while (j < size && !is_separator(data[j]))
			j++;
		*length = j - *start;
		return *length != 0;
	}
	return 0;
}

/*
 * Remove surviving classmapping nodes from this *variant*, so a reset must
 * encounter the constraint rather than repeat the original mapping crash.
 * The unmodified input is compiled separately below.
 */
static void blank_classmappings(uint8_t *text, size_t size)
{
	static const char keyword[] = "(classmapping";
	size_t i;

	for (i = 0; i + sizeof(keyword) - 1 <= size; i++) {
		size_t j;
		unsigned depth;

		if (memcmp(text + i, keyword, sizeof(keyword) - 1) != 0)
			continue;
		if (i + sizeof(keyword) - 1 < size &&
		    !is_separator(text[i + sizeof(keyword) - 1]))
			continue;

		depth = 0;
		for (j = i; j < size; j++) {
			if (text[j] == '(')
				depth++;
			else if (text[j] == ')' && --depth == 0) {
				j++;
				break;
			}
		}
		if (depth != 0)
			return;
		memset(text + i, ' ', j - i);
		i = j - 1;
	}
}

static void compile_constraint_variant(const uint8_t *data, size_t size,
				       size_t name_start, size_t name_length,
				       const char *expression)
{
	static const char before[] = "(constrain (";
	static const char between[] = ") ";
	static const char after[] = ")\n";
	size_t expression_length = strlen(expression);
	size_t prefix_length, length, offset;
	uint8_t *text;

	if (size > 16384 || name_length > 16384)
		return;
	prefix_length = sizeof(before) - 1 + name_length +
			sizeof(between) - 1 + expression_length +
			sizeof(after) - 1;
	length = prefix_length + size;
	text = malloc(length);
	if (text == NULL)
		return;

	offset = 0;
	memcpy(text + offset, before, sizeof(before) - 1);
	offset += sizeof(before) - 1;
	memcpy(text + offset, data + name_start, name_length);
	offset += name_length;
	memcpy(text + offset, between, sizeof(between) - 1);
	offset += sizeof(between) - 1;
	memcpy(text + offset, expression, expression_length);
	offset += expression_length;
	memcpy(text + offset, after, sizeof(after) - 1);
	offset += sizeof(after) - 1;
	memcpy(text + offset, data, size);

	blank_classmappings(text + prefix_length, size);
	compile_cil(text, length);
	free(text);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	size_t name_start, name_length;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	/*
	 * These variants retain the input's optional blocks and declarations,
	 * including the bytes that decide which optional fails. Their surviving
	 * constraint references the input's classpermission, while mappings are
	 * absent so they cannot mask a constraint-reset failure.
	 */
	if (find_classpermission(data, size, &name_start, &name_length)) {
		compile_constraint_variant(data, size, name_start, name_length,
					   "(eq u1 u2)");
		compile_constraint_variant(data, size, name_start, name_length,
					   "(eq (u1) (u2))");
	}

	/* Exact reference-harness mapping for the recorded PoC: no prefix,
	 * translation, changed option, or length adjustment. */
	compile_cil(data, size);
	return 0;
}