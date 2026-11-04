#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Scaffold prepended/appended to drive cil_resolve_classcommon on a
 * re-resolution path: a common declared inside an optional that gets
 * disabled (via an unresolvable reference), with a classcommon tying a
 * class to that common.  When the optional is disabled the resolver
 * resets and re-runs, re-entering cil_resolve_classcommon over the
 * (possibly reset) class/common state. */
static const char CC_HEADER[] =
	"(class file (read write))\n"
	"(common cmn (ioctl))\n"
	"(optional o1\n"
	"  (common cmn2 (getattr))\n"
	"  (classcommon file cmn)\n"
	"  (typeattributeset nonexistent_attr (nonexistent_type))\n"
	")\n"
	"(classcommon file cmn)\n";

static void run_once(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same byte-to-API mapping as the reference harness: raw (data,size). */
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
}

/* Exploration route: splice the fuzz bytes into a container that declares a
 * common/classcommon with one copy inside a failing optional and one outside,
 * then compile.  This drives cil_resolve_classcommon on the re-resolve path
 * (the H4 sibling site), a path the anchor PoC does not take. */
static void run_classcommon_variant(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	size_t hlen = sizeof(CC_HEADER) - 1;
	size_t total;
	uint8_t *buf;

	/* Guard against overflow and keep per-input work small. */
	if (size > (size_t)(1 << 20))
		size = 1 << 20;

	total = hlen + size;
	buf = (uint8_t *)malloc(total + 1);
	if (buf == NULL)
		return;

	memcpy(buf, CC_HEADER, hlen);
	if (size)
		memcpy(buf + hlen, data, size);
	buf[total] = '\0';

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 1);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, 0);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "variant", buf, total) != SEPOL_OK)
		goto exit;

	/* cil_compile -> cil_resolve_ast -> (optional disable + reset +
	 * re-resolve) -> cil_resolve_classcommon -> cil_symtab_map over
	 * class->perms, the H4 parallel site. */
	(void)cil_compile(db);

exit:
	cil_db_destroy(&db);
	free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (data == NULL)
		return 0;

	/* 1) Anchor: feed the PoC bytes to the API exactly as the reference
	 *    harness does, so the seeded PoC still reaches its known site. */
	run_once(data, size);

	/* 2) Explore: drive the same fuzzed bytes through the classcommon /
	 *    optional-disable re-resolution route (H4). */
	run_classcommon_variant(data, size);

	return 0;
}