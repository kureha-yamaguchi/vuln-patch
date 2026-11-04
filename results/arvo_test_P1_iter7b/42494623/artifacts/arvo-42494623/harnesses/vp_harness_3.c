/*
 * Variant-analysis harness for H3: cil_reset_classperms_list reached via
 * cil_reset_constrain / cil_reset_avrule (constrain/allow carrying classperms
 * inside a disabled optional), rather than via cil_reset_classmapping.
 *
 * Root cause: the reset path dereferences classpermission data that was freed
 * when an optional block containing it was disabled during resolution.
 *
 * New route vs. the accepted set:
 *   - the anchored PoC reaches the UAF through CIL_CLASSMAPPING; here we prepend
 *     an (optional ...) body that owns the anonymous classpermission through a
 *     (constrain ...) and (allow ...) statement, so __cil_reset_node reaches
 *     cil_reset_constrain / cil_reset_avrule -> cil_reset_classperms_list.
 *   - we call cil_build_policydb(...) + sepol_policydb_optimize + policy write
 *     (via cil_build_policydb path) only when compile succeeds; the real
 *     distinct work is driving the fuzz text through a constrain/avrule-bearing
 *     optional so the sibling reset dispatch branches execute.
 */
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * Build a CIL source buffer that forces the classperms list to be owned by
 * a constrain and an avrule inside an optional that gets disabled during
 * resolution. The fuzz bytes are spliced verbatim into the body so that the
 * recorded PoC remains a valid seed and mutations drive the parse/resolve/reset
 * machinery.
 */
static char *build_variant(const uint8_t *data, size_t size, size_t *out_len)
{
	/*
	 * Fixed scaffolding declaring minimal classes/types and an optional whose
	 * body declares an anonymous classpermission referenced by a constrain and
	 * an allow rule. If resolution disables the optional (e.g. because of a
	 * missing/undeclared reference reached through the mutated fuzz bytes), the
	 * classpermission is destroyed while the constrain/avrule classperms lists
	 * still reference it, and cil_reset_ast walks those dangling pointers.
	 */
	static const char prefix[] =
		"(class CLS (perm_a perm_b))\n"
		"(classorder (CLS))\n"
		"(sid SID0)\n"
		"(sidorder (SID0))\n"
		"(type ta)\n"
		"(type tb)\n"
		"(roletype object_r ta)\n"
		"(user u)\n"
		"(role object_r)\n"
		"(category c0)\n"
		"(categoryorder (c0))\n"
		"(sensitivity s0)\n"
		"(sensitivityorder (s0))\n"
		"(sensitivitycategory s0 (c0))\n"
		"(level lvl (s0 (c0)))\n"
		"(levelrange lr (lvl lvl))\n"
		"(context ctx (u object_r ta lr))\n"
		"(sidcontext SID0 ctx)\n"
		"(optional opt_outer\n"
		"  (optional opt_inner\n"
		"    (classpermission anon_cp)\n"
		"    (classpermissionset anon_cp (CLS (perm_a perm_b)))\n"
		"    (constrain (CLS (perm_a)) (eq t1 t2))\n"
		"    (allow ta tb (CLS (perm_a perm_b)))\n";

	/* After splicing the fuzz bytes we close the optionals. The fuzz payload
	 * can introduce a reference to something that fails to resolve, triggering
	 * the optional-disabling + reset re-resolution loop. */
	static const char suffix[] =
		"\n  )\n)\n";

	size_t prefix_len = sizeof(prefix) - 1;
	size_t suffix_len = sizeof(suffix) - 1;
	size_t total = prefix_len + size + suffix_len;

	char *buf = (char *)malloc(total + 1);
	if (!buf)
		return NULL;

	memcpy(buf, prefix, prefix_len);
	if (size)
		memcpy(buf + prefix_len, data, size);
	memcpy(buf + prefix_len + size, suffix, suffix_len);
	buf[total] = '\0';

	*out_len = total;
	return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;
	char *src = NULL;
	size_t src_len = 0;

	/* Keep the library's noise down and deterministic. */
	cil_set_log_level(CIL_ERR);

	src = build_variant(data, size, &src_len);
	if (!src)
		return 0;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const char *)src, src_len) != SEPOL_OK)
		goto exit;

	/*
	 * cil_compile drives build_ast -> resolve_ast; when an optional is disabled
	 * mid-resolution, cil_resolve_ast calls cil_reset_ast, which walks the AST
	 * and resets constrain/avrule nodes carrying classperms lists. That is the
	 * sibling route into cil_reset_classperms_list for H3.
	 */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* If compilation survived, push the (now resolved) AST through the binary
	 * emission path as well so the new route reaches policy construction on the
	 * fixed build. */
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
	free(src);
	return 0;
}