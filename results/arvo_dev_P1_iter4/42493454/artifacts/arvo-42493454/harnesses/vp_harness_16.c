#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* H3: drive input into __cil_verify_map_class via the pre_verify tree walk.
 *
 * Primary route (anchor): feed (data,size) to cil_add_file/cil_compile EXACTLY
 * like the reference harness so the recorded PoC still reaches
 * cil_post_process -> cil_pre_verify -> __cil_pre_verify_helper (CIL_MAP_CLASS)
 * -> __cil_verify_map_class -> cil_symtab_map -> __verify_map_perm_classperms
 * -> __cil_verify_classperms.
 *
 * Exploration: before the anchor, build a SECOND, independent cil_db whose CIL
 * text is a map-class/map-perm scaffold spliced with fuzzer bytes, with a
 * fuzzer-controlled number of map perms and classmapping targets. This drives
 * the same bytes through the map-class resolution/verification path with
 * different shapes (the "map class with multiple map perms" variant H3), and
 * exercises cil_write_policy_conf -- a public entry point the existing set
 * does not drive on this route.
 */

static struct cil_db *build_db(void)
{
	struct cil_db *db = NULL;
	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
	return db;
}

/* Build a map-class scaffold with fuzzer-controlled map perm count and a
 * partial/duplicate classmapping, then splice the raw fuzz payload at the end
 * (as its own CIL statements) so the parser still sees the PoC-style bytes. */
static void explore_map_class(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	char *cil = NULL;
	size_t cap, len = 0;
	unsigned nperms;
	unsigned i;

	if (size < 2)
		return;

	/* carve the controlling fields explicitly; give libFuzzer the range. */
	nperms = (unsigned)data[0];        /* number of map perms: 0..255 */
	if (nperms > 64)
		nperms = nperms % 64;      /* keep per-input work small */

	cap = 4096 + size * 2 + nperms * 64;
	cil = (char *)malloc(cap);
	if (!cil)
		return;

#define APP(s) do { \
	size_t _l = strlen(s); \
	if (len + _l < cap) { memcpy(cil + len, (s), _l); len += _l; } \
} while (0)

	APP("(sid SID)\n(sidorder (SID))\n");
	APP("(class base (p0 p1 p2))\n");
	APP("(classorder (base))\n");

	/* map class with a fuzzer-chosen number of map perms */
	APP("(classmap mc (");
	for (i = 0; i < nperms; i++) {
		char buf[32];
		snprintf(buf, sizeof(buf), "mp%u ", i);
		APP(buf);
	}
	APP("))\n");

	/* partial / duplicate classmappings referencing some of the map perms.
	 * Deliberately inconsistent: some map perms get no mapping, some get
	 * duplicate / self-referential ones -- the H3 condition. */
	for (i = 0; i < nperms; i++) {
		char buf[96];
		if ((data[1 + (i % (size - 1))] & 1) == 0) {
			snprintf(buf, sizeof(buf),
				 "(classmapping mc mp%u (base (p0)))\n", i);
			APP(buf);
		}
		if ((data[1 + (i % (size - 1))] & 2) != 0) {
			/* duplicate mapping -> early teardown of a classmapping */
			snprintf(buf, sizeof(buf),
				 "(classmapping mc mp%u (base (p1)))\n", i);
			APP(buf);
		}
		if ((data[1 + (i % (size - 1))] & 4) != 0) {
			/* self-referential map perm via another map class */
			snprintf(buf, sizeof(buf),
				 "(classmapping mc mp%u (mc (mp%u)))\n",
				 i, (i + 1) % (nperms ? nperms : 1));
			APP(buf);
		}
	}

	/* splice the raw fuzz payload as trailing CIL so the PoC-style bytes
	 * still reach the parser / build / resolve path on this db too. */
	if (len + 1 < cap) {
		cil[len++] = '\n';
		size_t room = cap - len - 1;
		size_t n = size < room ? size : room;
		memcpy(cil + len, data, n);
		len += n;
	}
	cil[len] = '\0';
#undef APP

	db = build_db();
	if (!db) {
		free(cil);
		return;
	}

	if (cil_add_file(db, "explore", (const uint8_t *)cil, len) == SEPOL_OK) {
		/* drives cil_build_ast -> cil_resolve_ast -> cil_post_process
		 * (-> cil_pre_verify -> __cil_verify_map_class) on the H3 shape */
		if (cil_compile(db) == SEPOL_OK) {
			/* public entry point not driven by the main chain on
			 * this route: text policy emission exercises the
			 * resolved map-class state further. */
			FILE *dn = fopen("/dev/null", "w");
			if (dn) {
				cil_write_policy_conf(dn, db);
				fclose(dn);
			}
		}
	}

	cil_db_destroy(&db);
	free(cil);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/* ---- EXPLORE (H3): map-class scaffold path, driven BEFORE the anchor
	 * so on the fixed build the fuzzer explores this route freely. ---- */
	explore_map_class(data, size);

	/* ---- ANCHOR: exact reference byte-to-API mapping for the PoC ---- */
	db = build_db();
	if (db == NULL)
		goto exit;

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

	if (sepol_policydb_write(pdb, pf) != 0)
		goto exit;

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}