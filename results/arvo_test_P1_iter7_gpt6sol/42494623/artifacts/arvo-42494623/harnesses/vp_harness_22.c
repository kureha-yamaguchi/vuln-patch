#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static void compile_input(const uint8_t *data, size_t size, const char *name)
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

	if (cil_add_file(db, name, data, size) == SEPOL_OK)
		(void)cil_compile(db);

	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	char variant[1024];
	int length;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size < 8 || size > 8192)
		return 0;

	/*
	 * Keep the map permission and its alias list outside both optionals.
	 * The inner optional owns the mapping's class-permissions entry. If it
	 * is removed, the surviving map permission may still alias that entry;
	 * removal of the outer optional supplies another resolution/reset pass.
	 * Every generated identifier is controlled by an entire input byte.
	 */
	length = snprintf(
		variant, sizeof(variant),
		"(class file (read))\n"
		"(classorder (file))\n"
		"(classmap zmap_%02x (zperm_%02x))\n"
		"(classpermission zcp_%02x)\n"
		"(classpermissionset zcp_%02x ((file (read))))\n"
		"(optional zouter_%02x\n"
		"  (optional zinner_%02x\n"
		"    (classmapping zmap_%02x zperm_%02x (zcp_%02x))\n"
		"    (allow zmissing_%02x zmissing_%02x (file (read))))\n"
		"  (allow zabsent_%02x zabsent_%02x (file (read))))\n",
		data[0], data[1],
		data[2], data[2],
		data[3], data[4],
		data[0], data[1], data[2],
		data[5], data[5],
		data[6], data[7]);

	if (length > 0 && (size_t)length < sizeof(variant))
		compile_input((const uint8_t *)variant, (size_t)length,
			      "mapping-alias-variant");

	/* Preserve the reference target's exact bytes-to-API mapping. */
	compile_input(data, size, "fuzz");
	return 0;
}