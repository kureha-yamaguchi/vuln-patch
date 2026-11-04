#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

#include <stddef.h>

static void quiet_log(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

/* Serialize a policydb into a heap buffer through the public writer. */
static int write_pdb_mem(sepol_policydb_t *pdb, char **out, size_t *outlen)
{
	struct sepol_policy_file *pf = NULL;
	char *buf = NULL;
	size_t len = 0;
	FILE *fp = open_memstream(&buf, &len);
	int rc = -1;

	*out = NULL;
	*outlen = 0;
	if (!fp)
		return -1;
	if (sepol_policy_file_create(&pf) != 0) {
		fclose(fp);
		free(buf);
		return -1;
	}
	sepol_policy_file_set_fp(pf, fp);
	rc = sepol_policydb_write(pdb, pf);
	fclose(fp);
	sepol_policy_file_free(pf);
	if (rc != 0) {
		free(buf);
		return -1;
	}
	*out = buf;
	*outlen = len;
	return 0;
}

static struct cil_db *make_db(int disable_dontaudit, int multiple_decls,
			      int disable_neverallow, int preserve_tunables,
			      int mls, int target, int policyvers,
			      int attrs_expand_generated, int handle_unknown)
{
	struct cil_db *db = NULL;
	cil_db_init(&db);
	if (!db)
		return NULL;
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	if (handle_unknown >= 0)
		cil_set_handle_unknown(db, handle_unknown);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, policyvers);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);
	return db;
}

/* Exploration pass: same bytes, alternate configuration and sibling APIs. */
static void explore_pass(const uint8_t *data, size_t size)
{
	uint8_t sel = (uint8_t)(data[size - 1] ^ (uint8_t)size);
	struct cil_db *db;
	sepol_policydb_t *pdb = NULL;
	char *s = NULL;
	size_t slen = 0;

	cil_set_log_level(CIL_INFO);

	db = make_db(sel & 1, 1 /* multiple_decls */, (sel >> 1) & 1,
		     (sel >> 2) & 1 /* preserve_tunables */,
		     (sel & 8) ? 1 : 0,
		     (sel & 16) ? SEPOL_TARGET_XEN : SEPOL_TARGET_SELINUX,
		     POLICYDB_VERSION_MAX, (sel >> 5) & 1,
		     (sel >> 6) % 3);
	if (!db)
		return;

	if (cil_add_file(db, "explore", (char *)data, size) != SEPOL_OK)
		goto out;
	if (cil_compile(db) != SEPOL_OK)
		goto out;

	/* Sibling string-export APIs over the resolved AST. */
	if (cil_filecons_to_string(db, &s, &slen) == SEPOL_OK)
		free(s);
	s = NULL;
	if (cil_userprefixes_to_string(db, &s, &slen) == SEPOL_OK)
		free(s);
	s = NULL;
	if (cil_selinuxusers_to_string(db, &s, &slen) == SEPOL_OK)
		free(s);
	s = NULL;

	{
		FILE *dn = fopen("/dev/null", "w");
		if (dn) {
			cil_write_policy_conf(dn, db);
			fclose(dn);
		}
	}

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto out;

	/* Oracle: serializing the same policydb twice must be byte-identical. */
	{
		char *a = NULL, *b = NULL;
		size_t al = 0, bl = 0;
		int ra = write_pdb_mem(pdb, &a, &al);
		int rb = write_pdb_mem(pdb, &b, &bl);
		if (ra == 0 && rb == 0) {
			if (al != bl || (al && memcmp(a, b, al) != 0)) {
				fprintf(stderr, "[oracle:pdb-write-nondeterministic] %zu vs %zu bytes\n", al, bl);
				abort();
			}
		} else if (ra != rb) {
			fprintf(stderr, "[oracle:pdb-write-flaky] rc %d vs %d\n", ra, rb);
			abort();
		}
		free(a);
		free(b);
	}

	sepol_policydb_optimize(pdb);
out:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	if (size == 0)
		return 0;

	cil_set_log_handler(quiet_log);

	/* 1) Explore with the same bytes before the anchored compile. */
	explore_pass(data, size);

	/* 2) Anchor: reference configuration and byte mapping. */
	cil_set_log_level(CIL_ERR);
	db = make_db(0, 0, 0, 0, -1, SEPOL_TARGET_SELINUX,
		     POLICYDB_VERSION_MAX, 0, -1);
	if (!db)
		return 0;

	if (cil_add_file(db, "fuzz", (char *)data, size) != SEPOL_OK)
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

	/* Oracle: optimized policy must also serialize deterministically. */
	{
		char *a = NULL, *b = NULL;
		size_t al = 0, bl = 0;
		if (write_pdb_mem(pdb, &a, &al) == 0 &&
		    write_pdb_mem(pdb, &b, &bl) == 0) {
			if (al != bl || (al && memcmp(a, b, al) != 0)) {
				fprintf(stderr, "[oracle:opt-pdb-write-nondeterministic] %zu vs %zu\n", al, bl);
				abort();
			}
		}
		free(a);
		free(b);
	}
exit:
	if (dev_null != NULL)
		fclose(dev_null);

	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}