#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Anchor: exact reference byte-to-API mapping so the recorded PoC still
 * drives cil_compile -> cil_post_process -> cil_pre_verify the same way. */
static void run_reference(const uint8_t *data, size_t size)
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

/*
 * H2 exploration route: build a CIL container in the harness that steers the
 * pre-verify walk into __cil_verify_classpermission (the CIL_CLASSPERMISSION
 * case in __cil_pre_verify_helper, which dereferences a classpermission's
 * ->classperms list through __cil_verify_classperms' SET branch).
 *
 * We emit the fixed scaffolding (sid/sidorder/class) that makes the library
 * reach the classpermission verification branch, then splice the raw fuzz
 * bytes into the classpermission/classpermissionset expression so the fuzzer
 * drives the dangling / aliased classperms condition on a different branch
 * than the recorded PoC's map-perm branch.
 */
static void run_classpermission_route(const uint8_t *data, size_t size)
{
	static const char header[] =
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(class c (p q r))\n"
		"(classorder (c))\n"
		"(classpermission cp)\n"
		"(classpermissionset cp (c (p)))\n"
		"(classpermission ";

	static const char middle[] = ")\n(classpermissionset ";

	static const char footer[] = " (c (";

	static const char tail[] = ")))\n";

	/* carve a small name out of the fuzz bytes (kept simple + live) */
	size_t namelen = 0;
	char name[8];
	for (size_t i = 0; i < size && namelen < sizeof(name) - 1; i++) {
		uint8_t b = data[i];
		if ((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')) {
			name[namelen++] = (char)b;
		} else if (b == 0) {
			break;
		}
	}
	if (namelen == 0) {
		name[0] = 'x';
		namelen = 1;
	}
	name[namelen] = '\0';

	/* Treat the fuzz payload as the permission-expression body spliced into
	 * the classpermissionset, so mutations vary the referenced perms. */
	size_t total = sizeof(header) - 1 + namelen +
		       sizeof(middle) - 1 + namelen +
		       sizeof(footer) - 1 + size +
		       sizeof(tail) - 1 + 1;

	char *buf = (char *)malloc(total);
	if (!buf)
		return;

	size_t off = 0;
	memcpy(buf + off, header, sizeof(header) - 1); off += sizeof(header) - 1;
	memcpy(buf + off, name, namelen); off += namelen;
	memcpy(buf + off, middle, sizeof(middle) - 1); off += sizeof(middle) - 1;
	memcpy(buf + off, name, namelen); off += namelen;
	memcpy(buf + off, footer, sizeof(footer) - 1); off += sizeof(footer) - 1;
	if (size) { memcpy(buf + off, data, size); off += size; }
	memcpy(buf + off, tail, sizeof(tail) - 1); off += sizeof(tail) - 1;
	buf[off] = '\0';

	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 1);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, 0);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "cp_route", (const uint8_t *)buf, off) != SEPOL_OK)
		goto exit;

	/* Drives cil_compile -> cil_post_process -> cil_pre_verify ->
	 * cil_tree_walk -> __cil_pre_verify_helper (CIL_CLASSPERMISSION) ->
	 * __cil_verify_classpermission -> __cil_verify_classperms. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* Extra sibling public entry point not used by accepted harnesses on
	 * this route: emit the policy.conf text form, exercising the walk over
	 * the (now verified) classpermission nodes a second way. */
	{
		FILE *dev_null = fopen("/dev/null", "w");
		if (dev_null) {
			(void)cil_write_policy_conf(dev_null, db);
			fclose(dev_null);
		}
	}

	(void)cil_build_policydb(db, &pdb);

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0)
		return 0;

	/* Anchor first: identical byte-to-API mapping as the reference harness.
	 * On the vulnerable build the recorded PoC crashes here at the known
	 * site. On the fixed build this returns and the new route below runs. */
	run_reference(data, size);

	/* Exploration: steer the same bytes into the classpermission-node
	 * verification path (H2), a sibling branch of __cil_verify_classperms. */
	run_classpermission_route(data, size);

	return 0;
}