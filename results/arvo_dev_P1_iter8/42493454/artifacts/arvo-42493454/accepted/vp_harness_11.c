#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a CIL document that drives cil_copy_classperms (H5):
 *   - a map class declared OUTSIDE any optional  (survives reset)
 *   - a (block B ...) containing a classmapping that borrows the map perm's
 *     classperms list, so blockinherit copies the classperms (cil_copy_classperms)
 *   - an (optional o (blockinherit B) <unresolvable>) that is disabled when the
 *     unresolvable statement fails, forcing reset + re-resolve, which frees the
 *     copied classperms while the map perm still references them.
 *
 * The fuzz bytes are spliced into the "payload" fields the library parses so
 * libFuzzer can mutate scope/ordering while the fixed scaffold keeps us in the
 * blockinherit-into-optional dialect.
 */

static int run_once(const char *buf, size_t len, int *rc_out)
{
	struct cil_db *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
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

	rc = cil_compile(db);   /* drives build->resolve(copy)->reset->pre_verify */
	*rc_out = rc;

	cil_db_destroy(&db);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/* Keep per-input work small but allow room for a meaningful payload. */
	if (size > (size_t)(1 << 20))
		return 0;

	/* Carve a controlling byte (not clamped to a safe value): it selects how
	 * the fuzz payload is spliced and whether an undeclared-ref forces optional
	 * disablement. Give libFuzzer the whole range. */
	uint8_t ctrl = (size > 0) ? data[0] : 0;
	const uint8_t *payload = (size > 1) ? data + 1 : (const uint8_t *)"";
	size_t plen = (size > 1) ? size - 1 : 0;

	/* Fixed magic/prelude that places the library in the right dialect:
	 * a valid minimal policy header plus the map class declared at top level. */
	static const char prelude[] =
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(type security_t)\n"
		"(type unlabeled_t)\n"
		"(class file (read write))\n"
		"(classorder (file))\n"
		"(classmap CM (p))\n"
		"(block B\n"
		"  (classmapping CM p (file (read)))\n"
		")\n";

	/* The optional body: blockinherit B copies B's classmapping/classperms,
	 * then an (allow ... bad_t ...) that references an undeclared type forces
	 * the optional to be disabled -> reset -> re-resolve. The fuzz payload is
	 * spliced here so mutations vary the failing/ordering content. */
	static const char opt_head[] = "(optional o\n  (blockinherit B)\n  ";
	static const char opt_tail[] =
		"\n  (allow bad_t self (file (read)))\n)\n";

	/* Depending on ctrl, add extra nesting / a second copy route so multiple
	 * reset passes run (several blockinherit / nested optional). */
	size_t capacity = sizeof(prelude) + sizeof(opt_head) + sizeof(opt_tail)
		+ plen + 512;
	char *buf = (char *)malloc(capacity);
	if (!buf)
		return 0;

	size_t off = 0;
	memcpy(buf + off, prelude, sizeof(prelude) - 1);
	off += sizeof(prelude) - 1;

	/* Optionally emit a second cooperating block so the copy path runs again. */
	if (ctrl & 0x01) {
		static const char block2[] =
			"(block B2\n"
			"  (classmapping CM p (file (write)))\n"
			")\n";
		memcpy(buf + off, block2, sizeof(block2) - 1);
		off += sizeof(block2) - 1;
	}

	memcpy(buf + off, opt_head, sizeof(opt_head) - 1);
	off += sizeof(opt_head) - 1;

	/* Splice the raw fuzz payload in as additional statements inside the
	 * optional. We wrap it defensively so a wild byte stream does not unbalance
	 * our parens: enclose in a comment-free inert block the parser will try to
	 * parse. We append it verbatim (no re-encoding) so the PoC seed remains
	 * valid, then always follow with the forced-unresolvable allow rule. */
	if (plen) {
		memcpy(buf + off, payload, plen);
		off += plen;
		buf[off++] = '\n';
	}

	/* Optionally add a nested optional + second blockinherit to force several
	 * resolve/reset passes. */
	if (ctrl & 0x02) {
		static const char nested[] = "(optional o2 (blockinherit B))\n";
		memcpy(buf + off, nested, sizeof(nested) - 1);
		off += sizeof(nested) - 1;
	}
	if (ctrl & 0x04) {
		static const char inh2[] = "(blockinherit B2)\n";
		memcpy(buf + off, inh2, sizeof(inh2) - 1);
		off += sizeof(inh2) - 1;
	}

	memcpy(buf + off, opt_tail, sizeof(opt_tail) - 1);
	off += sizeof(opt_tail) - 1;
	buf[off] = '\0';

	/* --- Route anchor: first compile exercises blockinherit copy + reset +
	 * pre_verify along the H5 path (cil_copy_classperms). --- */
	int rc1 = 0;
	int r1 = run_once(buf, off, &rc1);

	/* --- Metamorphic oracle: compilation of identical bytes must be
	 * deterministic. A differing result code across two independent runs on
	 * the same input would reveal state that survived db destruction / order
	 * dependence in the copy/reset machinery (the very region under test).
	 * This catches a fix that merely masks the UAF but leaves nondeterminism. */
	int rc2 = 0;
	int r2 = run_once(buf, off, &rc2);

	if (r1 == 0 && r2 == 0 && rc1 != rc2) {
		fprintf(stderr,
			"[oracle:compile-determinism] same input produced rc=%d then rc=%d\n",
			rc1, rc2);
		abort();
	}

	free(buf);
	return 0;
}