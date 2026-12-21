#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void compile_document(const uint8_t *text, size_t length)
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

static int identifier_char(uint8_t c)
{
	return (c >= 'a' && c <= 'z') ||
	       (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') ||
	       c == '_';
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	static const char declaration[] = "(classpermission ";
	char target[49];
	char prefix[192];
	char scaffold[1024];
	uint8_t *combined;
	size_t i, j, prefix_len;
	unsigned a = size > 0 ? data[0] : 0;
	unsigned b = size > 1 ? data[1] : 0;
	unsigned c = size > 2 ? data[2] : 0;
	unsigned d = size > 3 ? data[3] : 0;
	unsigned e = size > 4 ? data[4] : 0;
	int n;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}
	if (size > 65536)
		return 0;

	/*
	 * Add a surviving classpermission before the unmodified policy.
	 * Its set reference is taken from a classpermission declaration in
	 * the input, so mutations can change both the target and the
	 * optional-block pruning that might destroy it.
	 */
	n = snprintf(target, sizeof(target), "victim%02x", c);
	if (n < 0 || (size_t)n >= sizeof(target))
		return 0;

	for (i = 0; i + sizeof(declaration) - 1 < size; i++) {
		if (memcmp(data + i, declaration,
			   sizeof(declaration) - 1) != 0)
			continue;

		i += sizeof(declaration) - 1;
		for (j = 0; j + 1 < sizeof(target) &&
			    i + j < size && identifier_char(data[i + j]); j++)
			target[j] = (char)data[i + j];
		if (j != 0) {
			target[j] = '\0';
			break;
		}
	}

	n = snprintf(prefix, sizeof(prefix),
		     "(classpermission fuzzlive%02x)"
		     "(classpermissionset fuzzlive%02x (%s))",
		     b, b, target);
	if (n > 0 && (size_t)n < sizeof(prefix) &&
	    size <= SIZE_MAX - (size_t)n - 1) {
		prefix_len = (size_t)n;
		combined = malloc(prefix_len + size + 1);
		if (combined != NULL) {
			memcpy(combined, prefix, prefix_len);
			memcpy(combined + prefix_len, data, size);
			combined[prefix_len + size] = '\0';
			compile_document(combined, prefix_len + size);
			free(combined);
		}
	}

	/*
	 * Exercise the same surviving-set relationship without requiring
	 * mutations to preserve the rest of the recorded policy. Every
	 * identifier byte below retains its full 0..255 range.
	 */
	n = snprintf(scaffold, sizeof(scaffold),
		     "(class file (read write))"
		     "(classorder (file))"
		     "(classpermission live%02x)"
		     "(classpermissionset live%02x (gone%02x))"
		     "(optional outer%02x "
		       "(classpermission gone%02x)"
		       "(classpermissionset gone%02x (file (read)))"
		       "(allow missing%02x missing%02x (file (read)))"
		     ")",
		     a, a, (d & 1) ? c : b, d, b, b, e, e);
	if (n > 0 && (size_t)n < sizeof(scaffold))
		compile_document((const uint8_t *)scaffold, (size_t)n);

	/* Preserve the reference harness's exact bytes-to-API mapping. */
	compile_document(data, size);
	return 0;
}