#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Fixed CIL scaffold that reproduces the H6 dialect:
 *  - a map class and a classmap declared OUTSIDE the optional (survives reset)
 *  - an anonymous classpermissionset referencing the map class INSIDE an optional
 *  - a deliberately unresolvable reference in the SAME optional to force
 *    disablement -> reset -> cil_destroy_classperms of the anonymous set
 * The fuzz bytes are spliced into the rule body so libFuzzer owns the shape. */
static const char PRELUDE[] =
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(type security_t)\n"
	"(type unlabeled_t)\n"
	"(class CLS (p0 p1))\n"
	"(classorder (CLS))\n"
	"(classmap CM (mp0))\n"
	"(classmapping CM mp0 (CLS (p0)))\n"
	"(classpermission NCP)\n"
	"(optional OPTA\n"
	"  (classpermissionset NCP (CM (mp0)))\n";

/* Closes the optional; the fuzz body is inserted before this and typically
 * contains an unresolvable reference, forcing OPTA to be disabled. */
static const char OPT_TAIL[] =
	"\n  (allow security_t unlabeled_t (CM (mp0)))\n"
	")\n";

static const char EPILOGUE[] =
	"\n(allow security_t self (CM (mp0)))\n";

static int build_one(const char *buf, size_t len, int *compiled, int *built)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int rc = 0;

	*compiled = 0;
	*built = 0;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 1);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, 0);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, len) != SEPOL_OK)
		goto out;

	if (cil_compile(db) != SEPOL_OK)
		goto out;
	*compiled = 1;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto out;
	*built = 1;

out:
	sepol_policydb_free(pdb);
	cil_db_destroy(&db);
	(void)rc;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	size_t plen, tlen, elen, body, total;
	char *buf;
	int compiled_a = 0, built_a = 0;
	int compiled_b = 0, built_b = 0;

	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/* Cap body to keep executions fast. */
	body = size;
	if (body > 8192)
		body = 8192;

	plen = sizeof(PRELUDE) - 1;
	tlen = sizeof(OPT_TAIL) - 1;
	elen = sizeof(EPILOGUE) - 1;

	total = plen + body + tlen + elen;
	buf = (char *)malloc(total + 1);
	if (!buf)
		return 0;

	memcpy(buf, PRELUDE, plen);
	if (body)
		memcpy(buf + plen, data, body);
	memcpy(buf + plen + body, OPT_TAIL, tlen);
	memcpy(buf + plen + body + tlen, EPILOGUE, elen);
	buf[total] = '\0';

	/* First pass: drives the full region (build_ast -> resolve -> optional
	 * disable -> reset -> cil_destroy_classperms of the anonymous set ->
	 * pre-verify walk over the surviving map class). */
	build_one(buf, total, &compiled_a, &built_a);

	/* Second, independent pass with the SAME bytes on a fresh db. */
	build_one(buf, total, &compiled_b, &built_b);

	/* Metamorphic determinism oracle: the compiler/binary builder is a pure
	 * function of its input. Two independent builds of identical bytes must
	 * agree on whether compile and policydb construction succeeded. The H6
	 * root cause (a freed classperms node still reachable from a surviving
	 * map perm) produces state that depends on allocation/free timing, which
	 * can make one run succeed and the other fail -- a disagreement no
	 * sanitizer flags on its own. */
	if (compiled_a != compiled_b) {
		fprintf(stderr,
			"[oracle:cil-compile-determinism] compile result differs across identical inputs: %d vs %d\n",
			compiled_a, compiled_b);
		abort();
	}
	if (compiled_a && (built_a != built_b)) {
		fprintf(stderr,
			"[oracle:cil-build-determinism] build_policydb result differs across identical inputs: %d vs %d\n",
			built_a, built_b);
		abort();
	}

	free(buf);
	return 0;
}