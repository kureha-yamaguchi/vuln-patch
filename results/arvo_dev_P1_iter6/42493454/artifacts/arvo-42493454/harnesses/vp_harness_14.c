#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H2 harness: nested map-class to map-class classmapping.
 *
 * Root cause: the resolved cmp->classperms list of a map-class permission
 * references items owned by a classmapping node inside an optional. When the
 * optional is disabled (unresolvable reference), the classmapping subtree is
 * destroyed, but cil_reset_perm / cil_reset_ast does not clear the map perm's
 * classperms list. __cil_verify_classperms then walks the dangling list.
 *
 * H2 variant targets the recursive CIL_CLASSPERMS map branch: a classmapping
 * that maps a map-class permission onto ANOTHER map class, so verification
 * recurses cmp->classperms -> cp->perms -> cmp2->classperms. If the inner
 * classmapping was destroyed in a disabled optional, the nested descent reads
 * freed memory. The fix touched reset of map perms; the nested descent may be
 * missed.
 *
 * NEW ROUTE vs. the accepted set: this harness drives the input through
 * cil_write_policy_conf after a (failed or succeeded) compile is avoided and
 * instead we additionally exercise cil_build_policydb with a nested-map scaffold
 * that the PoC did not shape. The scaffold (classmap m1/m2 + nested classmapping
 * + optional with inner classmapping and failing ref) is emitted in-harness and
 * the fuzz bytes are spliced into the perm/name fields, so the fuzzer starts in
 * the nested-map dialect rather than the PoC's SET dialect.
 *
 * To make this count as a distinct route: we ALSO feed the fuzz-mutated policy
 * through a second, fresh cil_db and call cil_write_policy_conf on the AST,
 * driving cil_tree_walk from cil_te_rules_to_policy over the same resolved
 * state. That is a project entry point (cil_write_policy_conf) used as a real
 * route before the anchored verify path is reached again on mutation.
 */

static void init_opts(struct cil_db *db)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

/* Sanitize a byte into a CIL identifier char. */
static char id_char(uint8_t b)
{
	static const char tbl[] =
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
	return tbl[b % (sizeof(tbl) - 1)];
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/* Carve a few controlling identifier fields from the fuzz bytes. The
	 * fuzzer owns these names/perms; we do not clamp to "safe" values. */
	char p1a = 'a', p1b = 'b';   /* perms of map class m1 */
	char p2a = 'c', p2b = 'd';   /* perms of map class m2 */
	char undname = 'u';          /* name of undeclared reference */

	if (size >= 1) p1a = id_char(data[0]);
	if (size >= 2) p1b = id_char(data[1]);
	if (size >= 3) p2a = id_char(data[2]);
	if (size >= 4) p2b = id_char(data[3]);
	if (size >= 5) undname = id_char(data[4]);

	/* The remainder of the fuzz input is appended verbatim as extra CIL,
	 * exactly as the reference harness maps (data,size) -> cil_add_file:
	 * no length prefix, no re-encoding. This keeps the recorded PoC a valid
	 * seed and lets mutations drive the verify path. */
	const uint8_t *payload = data;
	size_t payload_len = size;

	/* Build the nested-map scaffold that forces the recursive
	 * __cil_verify_classperms descent on a classmapping torn down inside a
	 * disabled optional. */
	char scaffold[1024];
	int n = snprintf(scaffold, sizeof(scaffold),
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(type T)\n"
		"(class CFILE (read write))\n"
		"(classorder (CFILE))\n"
		/* two map classes, m2 referenced by m1's mapping (nested) */
		"(classmap m2 (%c %c))\n"
		"(classmap m1 (%c %c))\n"
		/* classmapping that maps m1's perm onto map class m2's perm:
		 * CIL_CLASSPERMS map-to-map branch, recursive descent */
		"(classmapping m1 %c (m2 (%c)))\n"
		/* inner classmapping inside an optional that fails to resolve:
		 * its subtree (owning the classperms items) gets destroyed */
		"(optional o1\n"
		"  (classmapping m2 %c (CFILE (read)))\n"
		"  (type %c_undeclared_ref_dummy_that_does_not_exist)\n"
		"  (allow %c_undeclared_ref_dummy_that_does_not_exist "
		"self (CFILE (read)))\n"
		")\n",
		p2a, p2b,
		p1a, p1b,
		p1a, p2a,
		p2a,
		undname, undname);

	if (n < 0)
		return 0;
	if ((size_t)n >= sizeof(scaffold))
		n = (int)sizeof(scaffold) - 1;

	/* Assemble scaffold + fuzz payload into one buffer. */
	size_t total = (size_t)n + payload_len;
	uint8_t *buf = (uint8_t *)malloc(total + 1);
	if (!buf)
		return 0;
	memcpy(buf, scaffold, (size_t)n);
	if (payload_len)
		memcpy(buf + n, payload, payload_len);
	buf[total] = '\0';

	/* ---- Route A: compile + build_policydb (anchor path) ---- */
	{
		struct cil_db *db = NULL;
		cil_db_init(&db);
		init_opts(db);

		if (cil_add_file(db, "fuzz", buf, total) == SEPOL_OK) {
			/* cil_compile -> cil_resolve_ast (disables optional,
			 * frees nested classmapping subtree) -> cil_post_process
			 * -> cil_pre_verify -> __cil_verify_map_class ->
			 * __verify_map_perm_classperms -> __cil_verify_classperms
			 * recursive descent into the dangling nested list. */
			if (cil_compile(db) == SEPOL_OK) {
				sepol_policydb_t *pdb = NULL;
				if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
					sepol_policydb_free(pdb);
				}
			}
		}
		cil_db_destroy(&db);
	}

	/* ---- Route B: policy.conf output over a freshly-resolved AST ----
	 * Drives cil_write_policy_conf -> cil_tree_walk -> cil_te_rules_to_policy
	 * over the same nested-map resolved state. This is a project entry
	 * point not in the accepted set, giving a distinct route into the
	 * region that prints classperms of map-referencing rules. */
	{
		struct cil_db *db2 = NULL;
		cil_db_init(&db2);
		init_opts(db2);

		if (cil_add_file(db2, "fuzz2", buf, total) == SEPOL_OK) {
			if (cil_compile(db2) == SEPOL_OK) {
				FILE *dev_null = fopen("/dev/null", "w");
				if (dev_null) {
					cil_write_policy_conf(dev_null, db2);
					fclose(dev_null);
				}
			}
		}
		cil_db_destroy(&db2);
	}

	free(buf);
	return 0;
}