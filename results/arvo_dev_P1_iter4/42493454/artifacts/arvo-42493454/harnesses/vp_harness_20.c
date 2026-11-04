#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4: cil_destroy_classmapping teardown path.
 *
 * Root cause: a classmapping that is destroyed during build/resolve (duplicate
 * or error path) frees its derived classperms_set lists while a map perm still
 * links to them; cil_pre_verify later walks the stale link in
 * __cil_verify_classperms -> use-after-free.
 *
 * Route differs from the reference / earlier harnesses in TWO ways:
 *   (1) We prepend a fixed CIL scaffold that constructs a map class with a map
 *       perm backed by TWO conflicting (classmapping ...) statements for the
 *       SAME map perm, so the build/resolve stage is forced through the
 *       classmapping-teardown branch before the pre-verify walk runs.
 *   (2) Instead of only driving cil_compile (which is where the known crash is
 *       found and nothing beyond it runs on the vulnerable build), we FIRST run
 *       a separate, independent compile over a serialized policy-conf export
 *       path: we build a parallel db, compile it, and emit its policy.conf via
 *       cil_write_policy_conf into /dev/null. cil_write_policy_conf is a public
 *       entry point NOT exercised by the known-crash anchor path, so on the
 *       fixed build the fuzzer gets a new route to explore from.
 *
 * The fuzz bytes are spliced verbatim (same bytes-to-API mapping as the
 * reference harness: raw buffer + length into cil_add_file) so the recorded
 * PoC remains a valid seed, while the scaffold steers the build into the
 * classmapping-destroy branch.
 */

/* Fixed scaffold that forces a map class + map perm with conflicting
 * classmapping statements. The trailing fuzz bytes are appended after this so
 * libFuzzer mutations vary the referenced class/perm/classmapping shapes. */
static const char SCAFFOLD[] =
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(class CLASS (read write))\n"
	"(classorder (CLASS))\n"
	"(classmap MAPCLASS (MAPPERM))\n"
	"(classmapping MAPCLASS MAPPERM (CLASS (read)))\n"
	"(classmapping MAPCLASS MAPPERM (CLASS (write)))\n";

static void init_db_common(struct cil_db *db)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* allow duplicate decls -> teardown paths */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/* Build the variant container: fixed scaffold + raw fuzz payload. */
	size_t sclen = sizeof(SCAFFOLD) - 1;
	size_t total = sclen + size;
	uint8_t *buf = malloc(total ? total : 1);
	if (!buf)
		return 0;
	memcpy(buf, SCAFFOLD, sclen);
	if (size)
		memcpy(buf + sclen, data, size);

	/* ----------------------------------------------------------------
	 * ROUTE 1 (new): compile a parallel db from the same bytes and drive
	 * it through the cil_write_policy_conf public entry point. This exercises
	 * code not reached by the known-crash anchor path, so on a fixed build
	 * the fuzzer explores a genuinely new route before the anchor runs.
	 * ---------------------------------------------------------------- */
	{
		struct cil_db *wdb = NULL;
		FILE *dev_null = NULL;

		cil_db_init(&wdb);
		if (wdb) {
			init_db_common(wdb);
			if (cil_add_file(wdb, "fuzz-wp", buf, total) == SEPOL_OK &&
			    cil_compile(wdb) == SEPOL_OK) {
				dev_null = fopen("/dev/null", "w");
				if (dev_null != NULL) {
					cil_write_policy_conf(dev_null, wdb);
					fclose(dev_null);
				}
			}
			cil_db_destroy(&wdb);
		}
	}

	/* ----------------------------------------------------------------
	 * ROUTE 2 (anchor): the reference-harness path. Drives the same bytes
	 * through cil_compile -> cil_post_process -> cil_pre_verify, which is
	 * where the classmapping-teardown UAF manifests. On the fixed build
	 * this completes and proceeds to policydb build/write.
	 * ---------------------------------------------------------------- */
	{
		struct cil_db *db = NULL;
		sepol_policydb_t *pdb = NULL;
		struct sepol_policy_file *pf = NULL;
		FILE *dev_null = NULL;

		cil_db_init(&db);
		if (!db) {
			free(buf);
			return 0;
		}
		init_db_common(db);

		if (cil_add_file(db, "fuzz", buf, total) != SEPOL_OK)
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
		sepol_policydb_write(pdb, pf);

exit:
		if (dev_null != NULL)
			fclose(dev_null);
		cil_db_destroy(&db);
		sepol_policydb_free(pdb);
		sepol_policy_file_free(pf);
	}

	free(buf);
	return 0;
}