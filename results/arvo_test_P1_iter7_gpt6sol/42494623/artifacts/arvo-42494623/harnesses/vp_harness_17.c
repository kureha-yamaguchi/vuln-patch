#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static int cil_space(uint8_t c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static size_t closing_paren(const uint8_t *data, size_t size, size_t start)
{
	size_t i;
	size_t depth = 0;

	for (i = start; i < size; i++) {
		if (data[i] == '(') {
			depth++;
		} else if (data[i] == ')') {
			if (depth == 0)
				return size;
			if (--depth == 0)
				return i + 1;
		}
	}
	return size;
}

static int find_classmap(const uint8_t *data, size_t size,
			 size_t *begin, size_t *end)
{
	size_t i;

	for (i = 0; i + 9 < size; i++) {
		if (memcmp(data + i, "(classmap", 9) != 0 ||
		    !cil_space(data[i + 9]))
			continue;

		*end = closing_paren(data, size, i);
		if (*end == size)
			return 0;
		*begin = i;
		return 1;
	}
	return 0;
}

/* Return the position of the first declaration in the outer optional. */
static int outer_child(const uint8_t *data, size_t size, size_t *position)
{
	size_t i, j;

	for (i = 0; i + 9 < size; i++) {
		if (memcmp(data + i, "(optional", 9) != 0 ||
		    !cil_space(data[i + 9]))
			continue;

		j = i + 9;
		while (j < size && cil_space(data[j]))
			j++;
		if (j == size || data[j] == '(' || data[j] == ')')
			return 0;

		while (j < size && !cil_space(data[j]) &&
		       data[j] != '(' && data[j] != ')')
			j++;
		while (j < size && cil_space(data[j]))
			j++;

		if (j < size && data[j] == '(') {
			*position = j;
			return 1;
		}
		return 0;
	}
	return 0;
}

/*
 * Relocate the fuzzed classmap declaration without changing its bytes or
 * the other declarations. A surviving map permission then precedes the
 * classmapping during the resolution reset.
 */
static uint8_t *move_classmap(const uint8_t *data, size_t size,
			      size_t begin, size_t end, size_t destination)
{
	uint8_t *out;
	size_t length = end - begin;

	if (destination > size ||
	    (destination > begin && destination < end))
		return NULL;

	out = malloc(size + 1);
	if (out == NULL)
		return NULL;

	if (destination <= begin) {
		memcpy(out, data, destination);
		memcpy(out + destination, data + begin, length);
		memcpy(out + destination + length, data + destination,
		       begin - destination);
		memcpy(out + end, data + end, size - end);
	} else {
		memcpy(out, data, begin);
		memcpy(out + begin, data + end, destination - end);
		memcpy(out + destination - length, data + begin, length);
		memcpy(out + destination, data + destination,
		       size - destination);
	}
	out[size] = '\0';
	return out;
}

static void compile_input(const uint8_t *data, size_t size)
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

	if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK)
		(void)cil_compile(db);

	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	size_t begin, end, child;
	uint8_t *variant;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size > 32768)
		return 0;

	if (find_classmap(data, size, &begin, &end)) {
		/* Keep the map permission alive even if either optional is pruned. */
		variant = move_classmap(data, size, begin, end, 0);
		if (variant != NULL) {
			compile_input(variant, size);
			free(variant);
		}

		/* Also test a map permission surviving in the parent optional. */
		if (outer_child(data, size, &child) && child < begin) {
			variant = move_classmap(data, size, begin, end, child);
			if (variant != NULL) {
				compile_input(variant, size);
				free(variant);
			}
		}
	}

	/* Preserve the reference harness's exact bytes-to-API mapping. */
	compile_input(data, size);
	return 0;
}