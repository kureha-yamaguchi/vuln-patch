#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static int token_end(uint8_t c)
{
	return c == 0 || c == '(' || c == ')' ||
	       c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static size_t classpermission_name(const uint8_t *data, size_t size,
				   char *name, size_t capacity)
{
	static const char marker[] = "(classpermission ";
	size_t i, start = size, length = 0;

	for (i = 0; i + sizeof(marker) - 1 <= size; i++) {
		if (memcmp(data + i, marker, sizeof(marker) - 1) == 0) {
			start = i + sizeof(marker) - 1;
			break;
		}
	}

	/* Keep mutations without the marker useful, without changing the
	 * original buffer passed to cil_add_file. */
	if (start == size) {
		start = 0;
		while (start < size && token_end(data[start]))
			start++;
	}

	while (start + length < size && length + 1 < capacity &&
	       !token_end(data[start + length]))
		length++;

	memcpy(name, data + start, length);
	name[length] = '\0';
	return length;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	struct cil_db *db = NULL;
	char name[129];
	char scaffold[512];
	int written;

	if (size == 0 || size > 16384)
		return 0;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (classpermission_name(data, size, name, sizeof(name)) == 0)
		return 0;

	/*
	 * Place a surviving constraint before the input's nested optionals.
	 * Its class-permissions reference names the declaration found in the
	 * unmodified input. If resolution prunes that declaration, resetting
	 * this earlier node traverses the constraint's resolved reference.
	 */
	written = snprintf(scaffold, sizeof(scaffold),
			   "(class h6_probe_class (h6_probe_perm))"
			   "(classorder (h6_probe_class))"
			   "(constrain (%s) (eq u1 u2))",
			   name);
	if (written < 0 || (size_t)written >= sizeof(scaffold))
		return 0;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "h6-constraint",
			 (const uint8_t *)scaffold, (size_t)written) != SEPOL_OK)
		goto done;

	/* Preserve the reference harness's exact bytes-to-API mapping. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto done;

	(void)cil_compile(db);

done:
	cil_db_destroy(&db);
	return 0;
}