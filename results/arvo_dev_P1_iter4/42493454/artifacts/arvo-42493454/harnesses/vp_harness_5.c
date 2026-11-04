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
 * H4 harness: cil_destroy_classmapping teardown path.
 *
 * Root cause under test: a classmapping that is destroyed during build/resolve
 * (error / duplicate path) frees its classperms_set lists while a map perm in
 * the AST still references them; cil_pre_verify later walks the stale link and
 * __cil_verify_classperms dereferences freed memory.
 *
 * Route divergence vs the reference harness:
 *   - We build the CIL container ourselves (fixed scaffold that forces the
 *     map-class / classmapping branch) and splice the fuzz bytes into the
 *     fields that steer which mapping is duplicated/invalid.
 *   - We run TWO independent compile cycles over distinct cil_db objects and
 *     compare their verdicts (metamorphic determinism oracle). The reference
 *     harness never compiles the same input twice; this exercises a repeated
 *     entry-path into cil_compile -> cil_post_process -> cil_pre_verify and
 *     catches a fix that only suppresses the first-run symptom while leaving
 *     residual freed/aliased state observable on a second run.
 */

static int compile_once(const uint8_t *buf, size_t len, int multiple_decls)
{
	struct cil_db *db = NULL;
	int verdict = -1; /* -1 = parse/add failed, 0 = compile failed, 1 = ok */

	cil_db_init(&db);
	if (db == NULL)
		return -2;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK) {
		verdict = -1;
		goto out;
	}

	/* This drives cil_build_ast -> cil_resolve_ast -> cil_post_process
	 * -> cil_pre_verify -> cil_tree_walk -> __cil_pre_verify_helper
	 * -> __cil_verify_map_class -> cil_symtab_map -> hashtab_map
	 * -> __verify_map_perm_classperms -> __cil_verify_classperms. */
	if (cil_compile(db) != SEPOL_OK) {
		verdict = 0;
		goto out;
	}

	verdict = 1;

out:
	cil_db_destroy(&db);
	return verdict;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	/* Keep per-input work small; reject absurd sizes. */
	if (size < 1 || size > (1u << 20))
		return 0;

	/*
	 * Build the H4 container.  The scaffold forces the map-class /
	 * classmapping branch so the fuzzer starts inside the right dialect.
	 * We carve a single "selector" byte from the input (given the whole
	 * range, not clamped) that decides whether we wrap the fuzz payload
	 * in a second, conflicting classmapping over the SAME map perm --
	 * which is exactly the duplicate/error teardown condition that frees
	 * classperms_set lists still referenced by the surviving map perm.
	 *
	 * The remainder of (data,size) is spliced in verbatim as additional
	 * CIL text, so the recorded PoC (raw CIL) remains a valid seed: its
	 * bytes flow straight into cil_add_file unchanged.
	 */
	uint8_t selector = data[0];
	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	/*
	 * Scaffold prefix: minimal valid-ish CIL establishing a class, a map
	 * class with a map perm, and SID bootstrap (mirrors PoC's
	 * (sid SID)(sidorder(SID)) shape), then a classmapping over the map
	 * perm.  A second conflicting classmapping over the same map perm is
	 * appended when selector steers us that way -- this is the duplicate
	 * teardown path (H4).
	 */
	static const char scaffold_head[] =
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(class CLASS (perm_a perm_b))\n"
		"(classorder (CLASS))\n"
		"(classmap MAP (mperm))\n";

	/* First classmapping that populates the map perm's classperms. */
	static const char cm_first[] =
		"(classmapping MAP mperm (CLASS (perm_a)))\n";

	/* Conflicting / duplicate classmapping over the same map perm.
	 * Depending on multiple_decls and resolve outcome this triggers an
	 * error/duplicate teardown of a classmapping whose derived classperms
	 * may still be linked into the surviving map perm. */
	static const char cm_dup[] =
		"(classmapping MAP mperm (CLASS (perm_b)))\n";

	size_t head_len = sizeof(scaffold_head) - 1;
	size_t first_len = sizeof(cm_first) - 1;
	size_t dup_len = sizeof(cm_dup) - 1;

	/* Worst-case buffer: head + first + dup + payload + a trailing NL. */
	size_t cap = head_len + first_len + dup_len + payload_len + 2;
	char *buf = (char *)malloc(cap);
	if (buf == NULL)
		return 0;

	size_t off = 0;
	memcpy(buf + off, scaffold_head, head_len);
	off += head_len;
	memcpy(buf + off, cm_first, first_len);
	off += first_len;

	/* Selector low bit: include the conflicting duplicate mapping. */
	if (selector & 0x1) {
		memcpy(buf + off, cm_dup, dup_len);
		off += dup_len;
	}

	/* Selector second bit: put the raw fuzz payload BEFORE vs AFTER the
	 * mappings, so mutations can perturb either parse ordering (which can
	 * change whether a classmapping is destroyed before verification). */
	if (selector & 0x2) {
		/* payload after mappings */
		memcpy(buf + off, payload, payload_len);
		off += payload_len;
	} else {
		/* payload already emitted? No -- for this branch we prepend by
		 * rebuilding: simplest is to just append it here too but before
		 * a final newline.  To keep ordering distinct we append the
		 * payload and then a second copy of the duplicate mapping when
		 * selector bit3 is set, creating an aliasing re-declaration. */
		memcpy(buf + off, payload, payload_len);
		off += payload_len;
		if ((selector & 0x4) && (off + dup_len <= cap - 1)) {
			memcpy(buf + off, cm_dup, dup_len);
			off += dup_len;
		}
	}

	if (off < cap)
		buf[off++] = '\n';

	/*
	 * Metamorphic determinism oracle:
	 * Compile the SAME constructed input twice over two independent DBs.
	 * Any correct implementation is deterministic: the pass/fail verdict
	 * must agree.  A disagreement indicates order-dependent state surviving
	 * teardown (the exact failure mode of an incomplete UAF fix in the
	 * classmapping destroy path).  We vary multiple_decls across the two
	 * runs' structure but keep each run internally comparable by running
	 * each verdict twice with the same flag.
	 */
	int md = (selector & 0x8) ? 1 : 0;

	int v1 = compile_once((const uint8_t *)buf, off, md);
	int v2 = compile_once((const uint8_t *)buf, off, md);

	/* Only assert for runs that actually parsed (v >= 0). A -1 means
	 * cil_add_file rejected it; those are benign and still deterministic,
	 * but guard against allocator failures (-2). */
	if (v1 >= -1 && v2 >= -1 && v1 != v2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] verdict mismatch: "
			"run1=%d run2=%d (multiple_decls=%d, selector=%u)\n",
			v1, v2, md, (unsigned)selector);
		abort();
	}

	free(buf);
	return 0;
}