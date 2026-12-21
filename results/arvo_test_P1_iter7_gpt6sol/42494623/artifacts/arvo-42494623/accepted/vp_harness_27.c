#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Compile a macro-expanded copy first. This sends the fuzzed CIL through
 * cil_copy_ast before classmapping resolution, while the subsequent compile
 * preserves the reference target's exact data/size mapping.
 */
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
	struct cil_db *db = NULL;
	struct cil_db *macro_db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	char prefix[96], suffix[96];
	char *expanded = NULL;
	int prefix_len, suffix_len;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	/*
	 * Keep the entire input as CIL: the bytes controlling optional pruning,
	 * classpermission references, and classmappings remain fuzz-controlled.
	 * Macro expansion copies those nodes before resolution creates aliases.
	 */
	if (size <= 8192) {
		unsigned a = size > 0 ? data[0] : 0;
		unsigned b = size > 1 ? data[1] : 0;
		unsigned c = size > 2 ? data[2] : 0;

		prefix_len = snprintf(prefix, sizeof(prefix),
				      "(macro fz_%02x%02x%02x () ",
				      a, b, c);
		suffix_len = snprintf(suffix, sizeof(suffix),
				      ")(call fz_%02x%02x%02x)",
				      a, b, c);
		if (prefix_len > 0 && (size_t)prefix_len < sizeof(prefix) &&
		    suffix_len > 0 && (size_t)suffix_len < sizeof(suffix)) {
			size_t total = (size_t)prefix_len + size +
				       (size_t)suffix_len;
			expanded = malloc(total);
			if (expanded != NULL) {
				memcpy(expanded, prefix, (size_t)prefix_len);
				memcpy(expanded + prefix_len, data, size);
				memcpy(expanded + prefix_len + size, suffix,
				       (size_t)suffix_len);

				init_db(&macro_db);
				if (cil_add_file(macro_db, "macro-fuzz",
						 (const uint8_t *)expanded,
						 total) == SEPOL_OK)
					(void)cil_compile(macro_db);
				cil_db_destroy(&macro_db);
				free(expanded);
			}
		}
	}

	/* The recorded PoC still reaches the original API unchanged. */
	init_db(&db);
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;
	if (cil_compile(db) != SEPOL_OK)
		goto exit;
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;
	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;
	if (sepol_policy_file_create(&pf) != 0)
		goto exit;
	sepol_policy_file_set_fp(pf, dev_null);
	(void)sepol_policydb_write(pdb, pf);

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}