#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Keep carved identifiers to a safe CIL identifier charset so the parser
 * accepts them; the fuzzer still controls structure, nesting and which
 * classpermission/classpermissionset the set body aliases. */
static void carve_ident(char *out, size_t outsz, const uint8_t *src, size_t n)
{
	static const char cs[] =
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
	size_t i;
	if (outsz == 0)
		return;
	if (n == 0) {
		/* fall back to a fixed identifier */
		snprintf(out, outsz, "x");
		return;
	}
	for (i = 0; i + 1 < outsz && i < n; i++)
		out[i] = cs[src[i] % (sizeof(cs) - 1)];
	out[i] = '\0';
	if (out[0] >= '0' && out[0] <= '9')
		out[0] = 'x';
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	enum cil_log_level log_level = CIL_ERR;
	struct cil_db *db = NULL;

	cil_set_log_level(log_level);

	/* ----------------------------------------------------------------
	 * Build the H1 variant container IN THE HARNESS.
	 *
	 * Fixed scaffold forces the library down the classpermissionset
	 * dialect: (class ...) + (classpermission cp) + (classpermissionset ...)
	 * which drives __cil_pre_verify_helper -> CIL_CLASSPERMISSION ->
	 * __cil_verify_classpermission -> __cil_verify_classperms SET branch.
	 *
	 * The fuzzer owns the class name, perm name, classpermission name,
	 * and the classpermissionset body (which may alias a freed /
	 * classmapping-derived list) via bytes carved from (data,size).
	 * The remaining raw fuzz payload is appended verbatim so mutations
	 * can introduce arbitrary additional statements (classmappings,
	 * map classes, nested sets) that make the set alias a destroyed list.
	 * ---------------------------------------------------------------- */

	char cls[32], perm[32], cpname[32], body[64];

	/* carve controlling fields from the front of the input */
	size_t off = 0;
	size_t take;

	take = (size > off) ? (data[off] % 20) : 0; off++;
	if (off + take > size) take = (off <= size) ? (size - off) : 0;
	carve_ident(cls, sizeof(cls), data + (off <= size ? off : size), take);
	off += take;

	take = (off < size) ? (data[off] % 20) : 0; off++;
	if (off + take > size) take = (off <= size) ? (size - off) : 0;
	carve_ident(perm, sizeof(perm), data + (off <= size ? off : size), take);
	off += take;

	take = (off < size) ? (data[off] % 20) : 0; off++;
	if (off + take > size) take = (off <= size) ? (size - off) : 0;
	carve_ident(cpname, sizeof(cpname), data + (off <= size ? off : size), take);
	off += take;

	take = (off < size) ? (data[off] % 40) : 0; off++;
	if (off + take > size) take = (off <= size) ? (size - off) : 0;
	carve_ident(body, sizeof(body), data + (off <= size ? off : size), take);
	off += take;

	/* The rest of the input is appended as raw CIL text so the fuzzer
	 * can grow the policy (classmapping / map class / sidorder etc.). */
	const uint8_t *rest = (off <= size) ? data + off : NULL;
	size_t rest_len = (off <= size) ? size - off : 0;

	/* Assemble the full CIL source. */
	size_t cap = 512 + rest_len;
	char *src = (char *)malloc(cap);
	if (!src)
		return 0;

	int n = snprintf(src, cap,
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(class %s (%s))\n"
		"(classorder (%s))\n"
		"(classpermission %s)\n"
		"(classpermissionset %s (%s (%s)))\n"
		"(classpermissionset %s ((%s (%s))))\n",
		cls, perm,
		cls,
		cpname,
		cpname, cls, perm,
		cpname, cls, body[0] ? body : perm);

	if (n < 0 || (size_t)n >= cap) {
		free(src);
		return 0;
	}

	size_t total = (size_t)n;
	if (rest_len > 0 && total + rest_len + 1 < cap) {
		src[total++] = '\n';
		memcpy(src + total, rest, rest_len);
		total += rest_len;
	}

	/* ----------------------------------------------------------------
	 * Drive the assembled policy through the real public API, the same
	 * bytes-to-API mapping the reference harness uses (buffer + length,
	 * no length prefix, no re-encoding) but through the classpermissionset
	 * dialect.  cil_compile -> cil_post_process -> cil_pre_verify ->
	 * cil_tree_walk -> __cil_pre_verify_helper -> __cil_verify_classpermission
	 * -> __cil_verify_classperms (SET branch) is the new route.
	 * ---------------------------------------------------------------- */
	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)src, total) != SEPOL_OK)
		goto exit;

	/* Anchored call: this reaches the verify region.  On the fixed
	 * build it returns and we continue; on the vulnerable build the
	 * SET-branch UAF (if present along this route) fires here. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* If compile succeeded, push the same db through the binary path to
	 * exercise more of the post-process region past pre_verify. */
	{
		sepol_policydb_t *pdb = NULL;
		if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
			sepol_policydb_free(pdb);
		}
	}

exit:
	cil_db_destroy(&db);
	free(src);
	return 0;
}