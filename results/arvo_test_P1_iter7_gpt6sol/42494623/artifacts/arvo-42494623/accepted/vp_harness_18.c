#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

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

static void compile_buffer(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;

	init_db(&db);
	if (db != NULL) {
		if (cil_add_file(db, "fuzz", buf, len) == SEPOL_OK)
			(void)cil_compile(db);
		cil_db_destroy(&db);
	}
}

static size_t find_bytes(const uint8_t *data, size_t size,
			 const char *needle, size_t needle_len)
{
	size_t i;

	if (needle_len > size)
		return size;
	for (i = 0; i <= size - needle_len; ++i) {
		if (memcmp(data + i, needle, needle_len) == 0)
			return i;
	}
	return size;
}

static int mapping_end(const uint8_t *data, size_t size,
		       size_t start, size_t *end)
{
	size_t i;
	size_t depth = 0;

	for (i = start; i < size; ++i) {
		if (data[i] == '(') {
			++depth;
		} else if (data[i] == ')') {
			if (depth == 0)
				return 0;
			if (--depth == 0) {
				*end = i + 1;
				return 1;
			}
		}
	}
	return 0;
}

/*
 * Put an AV rule where a classmapping in the input would have held
 * the classpermission reference. The replacement removes that mapping
 * from the reset walk; the insertion retains it as a separate case.
 */
static void compile_av_variant(const uint8_t *data, size_t size,
			       size_t map_start, size_t map_end,
			       size_t name_start, size_t name_len,
			       int replace)
{
	static const char header[] = "(type fuzzavsrc)\n";
	static const char before[] = "(allow fuzzavsrc fuzzavsrc (";
	static const char after[] = "))\n";
	size_t cap, pos = 0;
	uint8_t *buf;

	if (size > 16384 || map_start > map_end || map_end > size)
		return;

	cap = sizeof(header) - 1 + size + sizeof(before) - 1 +
	      name_len + sizeof(after) - 1 + 1;
	buf = malloc(cap);
	if (buf == NULL)
		return;

	memcpy(buf + pos, header, sizeof(header) - 1);
	pos += sizeof(header) - 1;
	memcpy(buf + pos, data, map_start);
	pos += map_start;
	memcpy(buf + pos, before, sizeof(before) - 1);
	pos += sizeof(before) - 1;
	memcpy(buf + pos, data + name_start, name_len);
	pos += name_len;
	memcpy(buf + pos, after, sizeof(after) - 1);
	pos += sizeof(after) - 1;
	if (!replace) {
		memcpy(buf + pos, data + map_start, map_end - map_start);
		pos += map_end - map_start;
	}
	memcpy(buf + pos, data + map_end, size - map_end);
	pos += size - map_end;

	compile_buffer(buf, pos);
	free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	static const char permission_decl[] = "(classpermission ";
	static const char mapping_decl[] = "(classmapping";
	size_t cp, name_start, name_len, map_start, map_end;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size <= 16384) {
		cp = find_bytes(data, size, permission_decl,
				sizeof(permission_decl) - 1);
		map_start = find_bytes(data, size, mapping_decl,
				       sizeof(mapping_decl) - 1);

		if (cp != size && map_start != size &&
		    mapping_end(data, size, map_start, &map_end)) {
			name_start = cp + sizeof(permission_decl) - 1;
			name_len = 0;
			while (name_start + name_len < size &&
			       name_len < 128 &&
			       data[name_start + name_len] != '(' &&
			       data[name_start + name_len] != ')' &&
			       data[name_start + name_len] != ' ' &&
			       data[name_start + name_len] != '\n' &&
			       data[name_start + name_len] != '\t') {
				++name_len;
			}

			if (name_len != 0) {
				compile_av_variant(data, size, map_start, map_end,
						   name_start, name_len, 1);
				compile_av_variant(data, size, map_start, map_end,
						   name_start, name_len, 0);
			}
		}
	}

	/* Preserve the reference target's exact bytes-to-API mapping. */
	compile_buffer(data, size);
	return 0;
}