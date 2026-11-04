#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3 harness: drive __cil_verify_map_class via a CIL container that defines a
 * (map class) with MULTIPLE map perms and a partial / fuzz-controlled
 * (classmapping ...). The pre-verify tree walk iterates mc->perms and invokes
 * __verify_map_perm_classperms -> __cil_verify_classperms on each map perm's
 * classperms, assuming every map-perm entry has a live classmapping backing it.
 *
 * We build the fixed scaffold bytes in-harness (so the fuzzer starts inside the
 * right dialect) and splice the raw fuzz bytes into the classmapping body.
 *
 * NEW ROUTE: in addition to the anchored cil_compile path, we run a SECOND,
 * independent compile of the SAME constructed input into a SECOND db and use
 * cil_build_policydb on it, then apply an idempotence oracle: two compiles of
 * identical input must agree on success/failure. A fix that makes verification
 * non-deterministic (or that only suppresses the symptom on one path) is caught.
 */

static int build_and_compile(const char *buf, size_t len, int *built_pdb)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int rc;

	*built_pdb = 0;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);           /* allow duplicate/partial decls */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, len) != SEPOL_OK) {
		cil_db_destroy(&db);
		return SEPOL_ERR;
	}

	/* ANCHOR: this walks the AST and reaches __cil_verify_map_class via
	 * cil_post_process -> cil_pre_verify for every (map class). */
	rc = cil_compile(db);
	if (rc != SEPOL_OK) {
		cil_db_destroy(&db);
		return SEPOL_ERR;
	}

	/* Drive the compiled state deeper into the region through policydb build. */
	if (cil_build_policydb(db, &pdb) == SEPOL_OK)
		*built_pdb = 1;

	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
	return SEPOL_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size == 0 || size > (1u << 20))
		return 0;

	/*
	 * Fixed scaffold that forces the MAP_CLASS verification branch:
	 *   - required sids / order
	 *   - a base class with a real permission
	 *   - a (classmap mc (mp1 mp2)) : a MAP class with MULTIPLE map perms
	 *   - a (classmapping ...) whose body is carved from the fuzz bytes.
	 *
	 * The fuzz bytes own the classmapping target(s): which map perm it binds,
	 * which class/perm it references, or whether the body is malformed enough
	 * that build/resolve tears it down -- leaving map-perm entries in mc->perms
	 * with classperms that the pre-verify walk still dereferences.
	 *
	 * We also inject a second raw-fuzz region at module scope so mutations can
	 * add further (classmapping ...) / (classpermission ...) statements that
	 * alias or free the same lists.
	 */
	static const char header[] =
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(type security_t)\n"
		"(type unlabeled_t)\n"
		"(class base (p q r))\n"
		"(classorder (base))\n"
		"(classmap mc (mp1 mp2))\n"
		"(classmapping mc mp1 ";

	static const char mid[] =
		")\n"
		"(classmapping mc mp2 ";

	static const char tail[] =
		")\n";

	/* Split the fuzz payload into two carved regions:
	 *   part A -> body of the first (classmapping mc mp1 <A>)
	 *   part B -> body of the second (classmapping mc mp2 <B>) + extra scope
	 * The split point itself is carved from the first byte, giving libFuzzer
	 * full control over how the two mappings differ (multiple map perms). */
	size_t split = (size_t)data[0] % (size + 1);
	const uint8_t *partA = data + 1 <= data + size ? data + 1 : data;
	size_t availA = (size > 1) ? (size - 1) : 0;
	if (split > availA)
		split = availA;

	size_t lenA = split;
	const uint8_t *bA = partA;
	size_t lenB = availA - split;
	const uint8_t *bB = partA + split;

	size_t total = (sizeof(header) - 1) + lenA +
		       (sizeof(mid) - 1) + lenB +
		       (sizeof(tail) - 1) + 1;

	char *buf = (char *)malloc(total);
	if (!buf)
		return 0;

	size_t off = 0;
	memcpy(buf + off, header, sizeof(header) - 1); off += sizeof(header) - 1;
	if (lenA) { memcpy(buf + off, bA, lenA); off += lenA; }
	memcpy(buf + off, mid, sizeof(mid) - 1); off += sizeof(mid) - 1;
	if (lenB) { memcpy(buf + off, bB, lenB); off += lenB; }
	memcpy(buf + off, tail, sizeof(tail) - 1); off += sizeof(tail) - 1;
	buf[off] = '\0';

	/* First compile (ANCHOR + route-in via cil_build_policydb). */
	int built1 = 0;
	int rc1 = build_and_compile(buf, off, &built1);

	/* Second independent compile of the IDENTICAL constructed input.
	 * Oracle: compilation of the same bytes must be deterministic. If one
	 * compile succeeds and the other fails (without crashing), the map-class
	 * verification is behaving non-deterministically on the same AST shape --
	 * a signal that a fix merely perturbed ordering/liveness rather than
	 * removing the dangling-classperms assumption. */
	int built2 = 0;
	int rc2 = build_and_compile(buf, off, &built2);

	free(buf);

	if (rc1 != rc2) {
		fprintf(stderr,
			"[oracle:mapclass-compile-determinism] identical CIL gave "
			"rc1=%d rc2=%d\n", rc1, rc2);
		abort();
	}
	if (rc1 == SEPOL_OK && rc2 == SEPOL_OK && built1 != built2) {
		fprintf(stderr,
			"[oracle:mapclass-pdb-determinism] identical CIL gave "
			"built_pdb1=%d built_pdb2=%d\n", built1, built2);
		abort();
	}

	return 0;
}