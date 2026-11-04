#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

static struct cil_db *make_db(void)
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	/* ------------------------------------------------------------------
	 * ANCHOR: reproduce the reference harness byte-to-API mapping exactly.
	 * The PoC bytes go straight into cil_add_file(..., data, size) and
	 * through cil_compile -> cil_post_process -> cil_pre_verify ->
	 * __cil_pre_verify_helper, which for CIL_MAP_CLASS and
	 * CIL_CLASSPERMISSION reaches __cil_verify_classperms.
	 * ------------------------------------------------------------------ */
	struct cil_db *db = make_db();

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto primary_done;

	if (cil_compile(db) != SEPOL_OK)
		goto primary_done;

	/* If compile succeeds, also drive the full binary/policy path so the
	 * same parsed state flows further; mirrors reference harness tail. */
	{
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
			(void)sepol_policydb_optimize(pdb);
			FILE *dn = fopen("/dev/null", "w");
			struct sepol_policy_file *pf = NULL;
			if (dn && sepol_policy_file_create(&pf) == 0) {
				sepol_policy_file_set_fp(pf, dn);
				(void)sepol_policydb_write(pdb, pf);
			}
			if (pf)
				sepol_policy_file_free(pf);
			if (dn)
				fclose(dn);
		}
		sepol_policydb_free(pdb);
	}

primary_done:
	cil_db_destroy(&db);

	/* ------------------------------------------------------------------
	 * EXPLORE (H1): open a NEW route into __cil_verify_classperms via the
	 * CIL_CLASSPERMISSION / SET branch (__cil_verify_classpermission ->
	 * __cil_verify_classperms), rather than the recorded CIL_MAP_CLASS
	 * route.  We build a SECOND, independently-parsed cil_db from a
	 * mutation of the fuzz bytes that is shaped to contain overlapping
	 * classpermission / classpermissionset declarations so the SET branch
	 * (cp_set->set->classperms) is walked.  This is a fresh parse +
	 * compile pass (re-entrant use of the whole pipeline) that the
	 * accepted harnesses do not perform.
	 * ------------------------------------------------------------------ */
	if (size < 1)
		return 0;

	/* Carve a selector byte from the input; give libFuzzer the full range,
	 * don't clamp to a "safe" value. */
	uint8_t sel = data[0];

	/* Static CIL scaffolding that declares classes/perms a classpermission
	 * and classpermissionset can legally reference, then two overlapping
	 * classpermission(set) declarations referencing a map class.  The
	 * fuzzed payload is appended so mutations can perturb the declarations
	 * and the verification walk order. */
	static const char head[] =
		"(class CLS (PERM))\n"
		"(classorder (CLS))\n"
		"(classpermission CP)\n"
		"(classmap MAP (MPERM))\n";

	/* Two alternative overlapping tails, selected by the carved byte, so
	 * the fuzzer can reach the SET branch along different declaration
	 * orderings. */
	static const char tail_a[] =
		"(classpermissionset CP ((CLS (PERM))))\n"
		"(classpermissionset CP ((CLS (PERM))))\n"
		"(classmapping MAP MPERM (CLS (PERM)))\n"
		"(classmapping MAP MPERM CP)\n";

	static const char tail_b[] =
		"(classmapping MAP MPERM CP)\n"
		"(classpermissionset CP ((CLS (PERM))))\n"
		"(classmapping MAP MPERM (CLS (PERM)))\n"
		"(classpermissionset CP ((CLS (PERM))))\n";

	const char *tail = (sel & 1) ? tail_a : tail_b;
	size_t tail_len = (sel & 1) ? (sizeof(tail_a) - 1) : (sizeof(tail_b) - 1);
	size_t head_len = sizeof(head) - 1;

	/* Append the remaining fuzz bytes as a payload so mutation drives the
	 * exploration; (data+1, size-1) is the mutable remainder. */
	size_t pay_len = size - 1;
	const uint8_t *pay = data + 1;

	size_t total = head_len + tail_len + pay_len + 1;
	char *buf = (char *)malloc(total + 1);
	if (!buf)
		return 0;

	size_t off = 0;
	memcpy(buf + off, head, head_len); off += head_len;
	memcpy(buf + off, tail, tail_len); off += tail_len;
	buf[off++] = '\n';
	memcpy(buf + off, pay, pay_len); off += pay_len;
	buf[off] = '\0';

	struct cil_db *db2 = make_db();
	if (cil_add_file(db2, "explore", (uint8_t *)buf, off) == SEPOL_OK) {
		/* cil_compile -> cil_post_process -> cil_pre_verify ->
		 * __cil_pre_verify_helper -> CIL_CLASSPERMISSION ->
		 * __cil_verify_classpermission -> __cil_verify_classperms
		 * (SET branch), the H1 sibling route. */
		(void)cil_compile(db2);
	}
	cil_db_destroy(&db2);

	free(buf);
	return 0;
}