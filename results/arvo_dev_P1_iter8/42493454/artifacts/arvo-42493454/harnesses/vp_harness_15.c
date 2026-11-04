#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a CIL db, add the given source buffer, and compile it.
 * Returns the cil_compile result (or an early error code). Caller owns nothing. */
static int compile_buf(const char *src, size_t len)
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

	int rc = cil_add_file(db, "fuzz", (const uint8_t *)src, len);
	if (rc != SEPOL_OK) {
		cil_db_destroy(&db);
		return rc;
	}

	rc = cil_compile(db);

	cil_db_destroy(&db);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	/* Need at least a couple of bytes to carve identifier fragments. */
	if (size == 0 || size > (1u << 20))
		return 0;

	/*
	 * Build the H8 variant container directly in the harness:
	 * a map class declared INSIDE an optional that is forced to fail to
	 * resolve (via a reference to an undeclared type), while a classmapping
	 * references that map class.  This exercises:
	 *   cil_gen_map_class -> (optional disable) -> cil_reset_ast /
	 *   cil_reset_class (CIL_MAP_PERM reset) -> re-resolve ->
	 *   cil_pre_verify -> __cil_verify_map_class -> __verify_map_perm_classperms
	 *   -> __cil_verify_classperms
	 * following a classperms structure whose owning classmapping subtree was
	 * destroyed during the reset of the disabled optional.
	 *
	 * The fuzz bytes are spliced into the identifier fields of the scaffold
	 * so the fuzzer starts inside the correct dialect and mutates the names,
	 * ordering and surrounding statements.  The recorded PoC (a full CIL
	 * policy document) is still a valid seed because we also feed the raw
	 * fuzz payload through unchanged in the second compile below.
	 */

	/* Carve two short identifier fragments from the head of the input.
	 * These are deliberately unclamped-in-value (any byte allowed); we only
	 * keep alnum/underscore characters so the CIL lexer accepts them as
	 * symbol names, falling back to a default so the scaffold stays valid. */
	char id_a[33];
	char id_b[33];
	size_t ai = 0, bi = 0;

	for (size_t i = 0; i < size && ai < sizeof(id_a) - 1; i++) {
		unsigned char c = data[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '_')
			id_a[ai++] = (char)c;
	}
	id_a[ai] = '\0';
	if (ai == 0) {
		strcpy(id_a, "cm");
	}

	for (size_t i = size; i-- > 0 && bi < sizeof(id_b) - 1; ) {
		unsigned char c = data[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '_')
			id_b[bi++] = (char)c;
	}
	id_b[bi] = '\0';
	if (bi == 0) {
		strcpy(id_b, "p");
	}

	/* Fixed CIL prelude so the policy is otherwise well-formed enough to
	 * reach resolution/verify. */
	static const char prelude[] =
		"(class file (read write))\n"
		"(classorder (file))\n"
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(type security_t)\n"
		"(user u)\n"
		"(role r)\n"
		"(category c0)\n"
		"(categoryorder (c0))\n"
		"(sensitivity s0)\n"
		"(sensitivityorder (s0))\n"
		"(sensitivitycategory s0 (c0))\n"
		"(allow security_t self (file (read)))\n"
		"(roletype r security_t)\n"
		"(userrole u r)\n"
		"(userlevel u (s0))\n"
		"(userrange u ((s0)(s0 (c0))))\n"
		"(sidcontext SID (u r security_t ((s0)(s0 (c0)))))\n";

	/*
	 * Scaffold:
	 *  - a top-level map class and a top-level classmapping referencing it,
	 *    plus a top-level named classpermission/classpermissionset so the
	 *    SET branch of __cil_verify_classperms is exercised;
	 *  - an optional whose body re-declares / re-maps using the SAME names
	 *    and then references an undeclared type, forcing the optional to be
	 *    disabled so the AST is reset and re-resolved.
	 */
	const char *fmt =
		"(classmap mapcls_%s (%s))\n"
		"(classmapping mapcls_%s %s (file (read)))\n"
		"(classpermission cp_%s)\n"
		"(classpermissionset cp_%s (file (write)))\n"
		"(optional opt_%s\n"
		"  (classmap mapcls_%s (%s))\n"
		"  (classmapping mapcls_%s %s (file (read write)))\n"
		"  (classpermissionset cp_%s (file (read)))\n"
		"  (roletype r undefined_type_%s)\n"
		")\n";

	/* Compose scaffold. */
	size_t cap = sizeof(prelude) + 512 + 16 * (sizeof(id_a) + sizeof(id_b));
	char *scaffold = (char *)malloc(cap);
	if (!scaffold)
		return 0;

	int n = snprintf(scaffold, cap, fmt,
			 id_a, id_b,       /* classmap name, perm */
			 id_a, id_b,       /* classmapping name, perm */
			 id_a,             /* classpermission name */
			 id_a,             /* classpermissionset name */
			 id_a,             /* optional name */
			 id_a, id_b,       /* inner classmap name, perm */
			 id_a, id_b,       /* inner classmapping name, perm */
			 id_a,             /* inner classpermissionset name */
			 id_b);            /* undefined type suffix */
	if (n < 0 || (size_t)n >= cap) {
		free(scaffold);
		return 0;
	}

	size_t full_len = sizeof(prelude) - 1 + (size_t)n + 1;
	char *full = (char *)malloc(full_len + 1);
	if (!full) {
		free(scaffold);
		return 0;
	}
	memcpy(full, prelude, sizeof(prelude) - 1);
	memcpy(full + sizeof(prelude) - 1, scaffold, (size_t)n);
	full[sizeof(prelude) - 1 + (size_t)n] = '\n';
	full[sizeof(prelude) - 1 + (size_t)n + 1] = '\0';
	free(scaffold);

	/* Primary route: drive the synthesised H8 variant through the full
	 * compile pipeline (build_ast -> resolve_ast [optional disable + reset]
	 * -> pre_verify -> __cil_verify_map_class). */
	int rc_scaffold = compile_buf(full, strlen(full));

	/* Metamorphic oracle (idempotence of the compiler on identical input):
	 * compiling the exact same source twice must agree on success/failure.
	 * A disagreement would indicate stale state surviving across the
	 * reset/re-resolve passes that are the heart of this bug class. */
	int rc_scaffold2 = compile_buf(full, strlen(full));
	if ((rc_scaffold == SEPOL_OK) != (rc_scaffold2 == SEPOL_OK)) {
		fprintf(stderr,
			"[oracle:compile-idempotence] identical CIL source compiled to "
			"different results: %d vs %d\n", rc_scaffold, rc_scaffold2);
		abort();
	}

	free(full);

	/* Anchor route: feed the raw fuzz payload unchanged (same bytes->API
	 * mapping as the reference harness) so the recorded PoC remains a valid
	 * seed and mutations of it continue to exercise the original path. */
	char *raw = (char *)malloc(size + 1);
	if (!raw)
		return 0;
	memcpy(raw, data, size);
	raw[size] = '\0';

	(void)compile_buf(raw, size);

	free(raw);
	return 0;
}