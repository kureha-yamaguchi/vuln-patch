#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H1 harness: __cil_verify_classpermission.
 *
 * Root cause under test: the CIL resolver assumes a classpermission's
 * `classperms` list stays valid as long as the classpermission exists.
 * A `classpermissionset` inside a disabled `optional` has its list items
 * freed when the optional subtree is destroyed, but
 * cil_reset_classpermission does not clear the classpermission's list.
 * __cil_pre_verify_helper -> __cil_verify_classpermission ->
 * __cil_verify_classperms then walks the dangling list items.
 *
 * Route differs from the recorded-PoC route (map class / classmapping):
 * here the sibling is a named classpermission + classpermissionset placed
 * inside a failing optional, with NO classmap involved. This drives
 * __cil_verify_classpermission (route-in, not yet exercised by this set)
 * rather than __cil_verify_map_class.
 *
 * To keep the recorded PoC a valid seed for the anchored route, we FIRST
 * feed the exact (data, size) bytes to cil_add_file/cil_compile just as
 * the reference harness does. Then, as a second, independent compile, we
 * build the H1 variant container around fuzz-carved fields and compile
 * that too.
 */

/* Minimal valid CIL base, modeled on the PoC prefix. */
static const char base_policy[] =
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(class file (read write open))\n"
	"(classorder (file))\n"
	"(type security_t)\n"
	"(type unlabeled_t)\n"
	"(typeattributeset cil_gen_require unlabeled_t)\n"
	"(role object_r)\n"
	"(user system_u)\n"
	"(userrole system_u object_r)\n"
	"(category c0)\n"
	"(categoryorder (c0))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(sensitivitycategory s0 (c0))\n"
	"(level systemlow (s0))\n"
	"(levelrange low_low (systemlow systemlow))\n"
	"(context defcon (system_u object_r security_t low_low))\n"
	"(sidcontext SID defcon)\n"
	"(roletype object_r security_t)\n"
	"(roletype object_r unlabeled_t)\n";

static void run_compile(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK) {
		cil_db_destroy(&db);
		return;
	}

	/* This drives cil_compile -> cil_resolve_ast -> cil_post_process ->
	 * cil_pre_verify -> __cil_pre_verify_helper -> __cil_verify_* . */
	cil_compile(db);

	cil_db_destroy(&db);
}

/* Copy a run of printable-ish bytes from data into a CIL identifier,
 * mapping anything unsuitable into a safe alphabet so the parser still
 * accepts it as a name. Returns number of name chars written. */
static size_t carve_name(char *out, size_t out_cap,
			 const uint8_t *data, size_t size, size_t off, size_t want)
{
	static const char alpha[] =
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
	size_t n = 0;
	if (want == 0)
		want = 1;
	while (n < want && n + 1 < out_cap) {
		uint8_t b = (off + n < size) ? data[off + n] : (uint8_t)(n + 1);
		out[n] = alpha[b % (sizeof(alpha) - 1)];
		n++;
	}
	out[n] = '\0';
	/* names must not start with a digit for safety */
	if (out[0] >= '0' && out[0] <= '9')
		out[0] = 'c';
	return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/*
	 * Anchor: feed the recorded PoC bytes to the API exactly as the
	 * reference harness does (same buffer, same length, no re-encoding,
	 * no prefix consumed). This keeps the seeded PoC a valid trigger.
	 */
	run_compile(data, size);

	/*
	 * Explore (H1): build the classpermission-inside-optional variant
	 * container, splicing fuzz bytes into the controlling fields:
	 *   - the classpermission name,
	 *   - the perms named by the classpermissionset,
	 *   - the undeclared reference that forces the optional to be disabled.
	 * The fixed magic/header (valid CIL base) is emitted by us; the
	 * fuzzer owns only the fields that matter.
	 */
	{
		char cpname[32];
		char perm1[32];
		char perm2[32];
		char undecl[32];

		/* Carve controlling fields from fuzz bytes. Give the fuzzer
		 * the whole range of these fields (no clamping to "safe"). */
		size_t off = 0;
		carve_name(cpname, sizeof(cpname), data, size, off, 4);
		off += 4;
		carve_name(perm1, sizeof(perm1), data, size, off, 4);
		off += 4;
		carve_name(perm2, sizeof(perm2), data, size, off, 4);
		off += 4;
		carve_name(undecl, sizeof(undecl), data, size, off, 6);

		/* Assemble the variant policy. */
		char *policy = NULL;
		size_t cap = sizeof(base_policy) + 1024;
		policy = (char *)malloc(cap);
		if (policy != NULL) {
			int w = snprintf(policy, cap,
				"%s"
				"(classpermission %s)\n"
				"(optional o1\n"
				"  (classpermissionset %s (file (%s %s)))\n"
				"  (allow %s self (file (read)))\n"
				")\n",
				base_policy,
				cpname,
				cpname, perm1, perm2,
				undecl /* undeclared type -> optional disabled */);

			if (w > 0 && (size_t)w < cap) {
				run_compile((const uint8_t *)policy, (size_t)w);
			}
			free(policy);
		}
	}

	/*
	 * Second explore pass: a nested/compound variant that both declares
	 * the classpermission outside the optional and places its
	 * classpermissionset inside a failing optional referencing an
	 * undeclared class, so the resolver disables the optional and resets
	 * while the outer classpermission still references freed list items.
	 */
	{
		char cpname[32];
		char undecl_class[32];

		size_t off = 2;
		carve_name(cpname, sizeof(cpname), data, size, off, 5);
		off += 5;
		carve_name(undecl_class, sizeof(undecl_class), data, size, off, 6);

		char *policy = NULL;
		size_t cap = sizeof(base_policy) + 1024;
		policy = (char *)malloc(cap);
		if (policy != NULL) {
			int w = snprintf(policy, cap,
				"%s"
				"(classpermission %s)\n"
				"(optional o2\n"
				"  (classpermissionset %s (file (read)))\n"
				"  (classpermissionset %s (%s (read)))\n"
				")\n",
				base_policy,
				cpname,
				cpname,
				cpname,
				undecl_class /* undeclared class -> optional disabled */);

			if (w > 0 && (size_t)w < cap) {
				run_compile((const uint8_t *)policy, (size_t)w);
			}
			free(policy);
		}
	}

	return 0;
}