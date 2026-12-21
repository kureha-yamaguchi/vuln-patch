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
	return c == ' ' || c == '\t' || c == '\n' ||
	       c == '\r' || c == '\f';
}

/*
 * Find a classmapping's class-permissions expression. Reusing its exact
 * expression keeps the fuzzed reference and its resolved target together.
 */
static int find_mapping(const uint8_t *data, size_t size,
			size_t *mapping, size_t *expr, size_t *expr_len)
{
	static const char keyword[] = "(classmapping";
	size_t i, p, start, end;
	int depth;

	for (i = 0; i + sizeof(keyword) - 1 < size; i++) {
		if (memcmp(data + i, keyword, sizeof(keyword) - 1) != 0)
			continue;

		p = i + sizeof(keyword) - 1;
		if (!cil_space(data[p]))
			continue;

		/* Skip the classmap and map-permission names. */
		for (int field = 0; field < 2; field++) {
			while (p < size && cil_space(data[p]))
				p++;
			start = p;
			while (p < size && !cil_space(data[p]) &&
			       data[p] != '(' && data[p] != ')')
				p++;
			if (p == start)
				break;
		}
		if (p == start)
			continue;

		while (p < size && cil_space(data[p]))
			p++;
		if (p >= size || data[p] != '(')
			continue;

		start = p;
		depth = 0;
		for (; p < size; p++) {
			if (data[p] == '(')
				depth++;
			else if (data[p] == ')' && --depth == 0)
				break;
		}
		if (p == size || depth != 0)
			continue;
		end = p + 1;

		while (++p < size && cil_space(data[p]))
			;
		if (p >= size || data[p] != ')')
			continue;

		*mapping = i;
		*expr = start;
		*expr_len = end - start;
		return 1;
	}
	return 0;
}

static void compile_input(const uint8_t *input, size_t length)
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

	if (cil_add_file(db, "fuzz", input, length) == SEPOL_OK)
		(void)cil_compile(db);

	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	char map[32], perm[32], cp[32];
	char prefix[256], standalone[1024];
	size_t mapping, expr, expr_len;
	int prefix_len, standalone_len;
	uint8_t *variant;
	size_t variant_len, at;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}
	if (size < 7 || size > 8192)
		return 0;

	snprintf(map, sizeof(map), "fzmap_%02x%02x",
		 (unsigned)data[0], (unsigned)data[1]);
	snprintf(perm, sizeof(perm), "fzperm_%02x%02x",
		 (unsigned)data[2], (unsigned)data[3]);
	snprintf(cp, sizeof(cp), "fzcp_%02x%02x",
		 (unsigned)data[4], (unsigned)data[5]);

	/*
	 * Insert a surviving classmap and mapping immediately before an
	 * existing mapping. They occupy the same optional scope, but the new
	 * map permission is visited before either mapping during AST reset.
	 */
	if (find_mapping(data, size, &mapping, &expr, &expr_len)) {
		prefix_len = snprintf(prefix, sizeof(prefix),
				      "(classmap %s (%s))"
				      "(classmapping %s %s ",
				      map, perm, map, perm);
		if (prefix_len > 0 && (size_t)prefix_len < sizeof(prefix)) {
			variant_len = size + (size_t)prefix_len + expr_len + 1;
			variant = malloc(variant_len);
			if (variant != NULL) {
				at = 0;
				memcpy(variant + at, data, mapping);
				at += mapping;
				memcpy(variant + at, prefix, (size_t)prefix_len);
				at += (size_t)prefix_len;
				memcpy(variant + at, data + expr, expr_len);
				at += expr_len;
				variant[at++] = ')';
				memcpy(variant + at, data + mapping, size - mapping);
				compile_input(variant, variant_len);
				free(variant);
			}
		}
	}

	/* An independent nested-optional map-permission variant. */
	standalone_len = snprintf(
		standalone, sizeof(standalone),
		"(class file (read))(classorder (file))"
		"(classmap %s (%s))"
		"(classmapping %s %s (%s))"
		"(optional outer_%02x"
		" (optional inner_%02x"
		"  (classpermission %s)"
		"  (classpermissionset %s ((file (read))))"
		"  (allow missing_%02x missing_%02x (file (read)))))",
		map, perm, map, perm, cp,
		(unsigned)data[0], (unsigned)data[1],
		cp, cp, (unsigned)data[6], (unsigned)data[6]);
	if (standalone_len > 0 && (size_t)standalone_len < sizeof(standalone))
		compile_input((const uint8_t *)standalone, (size_t)standalone_len);

	/* Preserve the reference harness's unmodified bytes-to-API mapping. */
	compile_input(data, size);
	return 0;
}