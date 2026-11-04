#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stddef.h>

/*
 * H2 route: cil_compile -> cil_post_process -> cil_pre_verify ->
 * __cil_pre_verify_helper -> __cil_verify_map_class -> cil_symtab_map ->
 * hashtab_map -> __verify_map_perm_classperms -> __cil_verify_classperms.
 *
 * Run 1: the reference mapping (data,size) -> cil_add_file, same settings,
 *        so the recorded PoC is a valid seed.
 * Run 2: same bytes, different db settings (multiple_decls, tunables, mls)
 *        selected from the input, which changes which duplicate/optional
 *        declarations get destroyed before pre-verify.
 * Run 3: a container that declares a map class and puts its classmapping
 *        inside an optional that fails in a later resolve pass. Disabling
 *        the optional destroys the classmapping's classperms after the map
 *        perm may already point at them. The fuzz bytes are spliced in after
 *        the container.
 */

static void quiet_log(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

static void setup_db(struct cil_db *db, int multiple_decls, int preserve_tunables,
		     int mls, int disable_neverallow)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

static void run_compile(const char *buf, size_t len, int multiple_decls,
			int preserve_tunables, int mls, int disable_neverallow,
			int build)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;
	setup_db(db, multiple_decls, preserve_tunables, mls, disable_neverallow);

	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
		goto out;
	if (cil_compile(db) != SEPOL_OK)
		goto out;
	if (build) {
		if (cil_build_policydb(db, &pdb) != SEPOL_OK)
			goto out;
	}
out:
	cil_db_destroy(&db);
	if (pdb)
		sepol_policydb_free(pdb);
}

static const char preamble[] =
	"(classmap fz_cm (fz_p0 fz_p1))\n"
	"(classpermission fz_cp)\n"
	"(optional fz_opt\n"
	"  (classmapping fz_cm fz_p0 (fz_c (fz_q)))\n"
	"  (classmapping fz_cm fz_p1 fz_cp)\n"
	"  (classpermissionset fz_cp (fz_c (fz_q)))\n"
	"  (allow fz_missing_t self (fz_cm (fz_p0 fz_p1)))\n"
	")\n"
	"(optional fz_opt2\n"
	"  (classmapping fz_cm fz_p1 (fz_cm (fz_p0)))\n"
	"  (typeattributeset fz_missing_attr (fz_missing2_t))\n"
	")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_handler(quiet_log);
		inited = 1;
	}
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* Run 1: anchor, identical bytes->API mapping as reference harness. */
	run_compile((const char *)data, size, 0, 0, -1, 0, 1);

	/* Run 2: same text, settings selected by the last byte (full range). */
	{
		uint8_t sel = data[size - 1];
		int multiple_decls = (sel & 1) ? 1 : 0;
		int preserve_tunables = (sel & 2) ? 1 : 0;
		int mls;
		switch ((sel >> 2) & 3) {
		case 0: mls = -1; break;
		case 1: mls = 0; break;
		default: mls = 1; break;
		}
		int disable_neverallow = (sel & 0x10) ? 1 : 0;
		if (sel != 0 || size > 1)
			run_compile((const char *)data, size, multiple_decls,
				    preserve_tunables, mls, disable_neverallow, 0);
	}

	/* Run 3: map-class container with optional-dropped classmappings. */
	{
		size_t plen = sizeof(preamble) - 1;
		size_t total = plen + size + 1;
		char *buf = (char *)malloc(total);
		if (buf == NULL)
			return 0;
		memcpy(buf, preamble, plen);
		memcpy(buf + plen, data, size);
		buf[plen + size] = '\n';
		run_compile(buf, total, (data[0] & 1) ? 1 : 0, 0, -1, 0, 0);
		free(buf);
	}

	return 0;
}