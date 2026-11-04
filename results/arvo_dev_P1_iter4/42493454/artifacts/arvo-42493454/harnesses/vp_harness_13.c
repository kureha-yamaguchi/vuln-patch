#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a CIL document that reaches __cil_verify_classpermission via the
 * CIL_CLASSPERMISSION case of __cil_pre_verify_helper. We emit a fixed
 * header (sid/sidorder/type/class scaffold) that makes the compiler accept
 * the policy far enough to run cil_pre_verify, then splice the fuzz bytes
 * into the classpermission expression body so libFuzzer mutates the field
 * that controls the classperms list this site dereferences. */

static int compile_once(const char *buf, size_t len)
{
	struct cil_db *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* tolerate duplicate decls -> teardown paths */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, len) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1;
	}

	rc = cil_compile(db);   /* -> cil_post_process -> cil_pre_verify -> walk */

	cil_db_destroy(&db);
	return (rc == SEPOL_OK) ? 0 : 1;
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
	if (size > (1u << 18))
		size = 1u << 18;

	/* Fixed scaffold that establishes a map class plus a classpermission
	 * node whose classperms list is where __cil_verify_classpermission
	 * walks.  The fuzz bytes become the classpermission expression and a
	 * trailing free-form region so mutation can shape the classperms /
	 * classpermissionset aliasing that drives the sibling UAF. */
	static const char header[] =
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(type security_t)\n"
		"(type unlabeled_t)\n"
		"(class CLS (perm1 perm2))\n"
		"(classorder (CLS))\n"
		"(classpermission cp_named)\n"
		"(classpermissionset cp_named ((CLS (perm1 perm2))))\n"
		"(classmap CM (mperm))\n"
		"(classmapping CM mperm ";
	/* After header we splice the fuzz-controlled expression (the classperms
	 * the mapping / classpermission references), then close it, then append
	 * the raw fuzz bytes as additional free-form CIL so the parser can
	 * construct arbitrary sibling classpermission / classpermissionset
	 * shapes. */
	static const char mid[] =
		")\n"
		"(classpermission cp_fuzz)\n"
		"(classpermissionset cp_fuzz (";
	static const char tail[] = "))\n";

	/* Split the fuzz bytes: first half feeds the mapping classperms
	 * expression, second half feeds the classpermissionset body.  Each
	 * half is a NUL-free copy spliced into the document. */
	size_t half = size / 2;
	size_t h2 = size - half;

	/* Build the composite document in a single malloc'd, NUL-terminated
	 * buffer.  We strip embedded NULs by replacing them with spaces so the
	 * whole fuzz range stays meaningful to the parser. */
	size_t total = sizeof(header) - 1 + half +
		       sizeof(mid) - 1 + h2 +
		       sizeof(tail) - 1 +
		       size + 2 + 1; /* trailing raw fuzz + newline + NUL */

	char *doc = (char *)malloc(total);
	if (!doc)
		return 0;

	size_t off = 0;
	memcpy(doc + off, header, sizeof(header) - 1);
	off += sizeof(header) - 1;

	for (size_t i = 0; i < half; i++) {
		char c = (char)data[i];
		doc[off++] = (c == '\0') ? ' ' : c;
	}

	memcpy(doc + off, mid, sizeof(mid) - 1);
	off += sizeof(mid) - 1;

	for (size_t i = 0; i < h2; i++) {
		char c = (char)data[half + i];
		doc[off++] = (c == '\0') ? ' ' : c;
	}

	memcpy(doc + off, tail, sizeof(tail) - 1);
	off += sizeof(tail) - 1;

	/* Append the entire raw fuzz range again as free-form trailing CIL so
	 * libFuzzer's PoC (which is complete valid CIL) is also exercised in
	 * its original shape, anchoring us to the recorded seed while the
	 * spliced region above opens the classpermission route. */
	doc[off++] = '\n';
	for (size_t i = 0; i < size; i++) {
		char c = (char)data[i];
		doc[off++] = (c == '\0') ? ' ' : c;
	}
	doc[off++] = '\n';
	doc[off] = '\0';

	/* Route 1: the spliced classpermission-bearing document. This drives
	 * the fuzzed field through cil_compile -> cil_pre_verify ->
	 * __cil_pre_verify_helper (CIL_CLASSPERMISSION) ->
	 * __cil_verify_classpermission -> __cil_verify_classperms. */
	int r1 = compile_once(doc, off);

	/* Route 2 (metamorphic / idempotence oracle): compile the SAME bytes a
	 * second time on a fresh, independent db.  A correct implementation is
	 * deterministic: the pass/fail outcome of cil_compile on identical
	 * input must not depend on prior runs (no shared/global state, no
	 * stale ownership surviving into a second parse).  If the two
	 * independent compilations of the exact same document disagree on
	 * success, a dangling-ownership / global-teardown defect is present
	 * that no sanitizer would flag unless it also happens to crash. */
	int r2 = compile_once(doc, off);

	free(doc);

	if (r1 >= 0 && r2 >= 0 && r1 != r2) {
		fprintf(stderr,
			"[oracle:compile_determinism] identical input compiled to "
			"differing outcomes across independent dbs: %d vs %d\n",
			r1, r2);
		abort();
	}

	return 0;
}