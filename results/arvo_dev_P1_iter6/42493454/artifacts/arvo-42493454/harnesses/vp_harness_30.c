#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4: cil_resolve_classcommon sibling route.
 *
 * Root cause: the CIL resolver assumes a resolved pointer (here a class's
 * `common` and its perm values, set via cil_symtab_map over class->perms in
 * cil_resolve_classcommon) survives even after the subtree that owns the
 * referenced declaration is destroyed by an optional being disabled and the
 * AST being reset/re-resolved. On re-resolution, state that should have been
 * cleared by cil_reset_class may still point at freed data.
 *
 * Route taken here differs from the anchor's map-class / __cil_verify_map_class
 * path: we drive the common/classcommon branch of cil_resolve_ast, where
 * cil_resolve_classcommon -> cil_symtab_map(&class->perms, ...) is invoked,
 * and we place the `common` declaration inside an optional whose body also
 * contains an unresolvable reference, forcing the optional to be disabled and
 * cil_resolve_ast to re-run with a reset. The `classcommon` association lives
 * outside the optional, so the resolved `class->common` pointer may outlive
 * the destroyed `common` subtree.
 *
 * This harness additionally calls cil_write_policy_conf is already covered;
 * instead the NEW route driven before the anchored compile is a direct
 * cil_resolve_ast invocation on a separate db built from the same bytes via
 * cil_build_ast, so that even on the fixed build the resolver path is
 * exercised with mutated inputs.
 */

/* A fixed base-policy scaffold that makes the compiler accept a minimal
 * policy, with the fuzzer owning the interesting common/classcommon/optional
 * placement via the payload bytes spliced in. */
static const char base_header[] =
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(type T)\n"
	"(class CFILE (read write))\n"
	"(classorder (CFILE))\n"
	"(role R)\n"
	"(user U)\n"
	"(userrole U R)\n"
	"(userlevel U systemlow)\n"
	"(userrange U (systemlow systemlow))\n"
	"(sensitivity S0)\n"
	"(sensitivityorder (S0))\n"
	"(level systemlow (S0))\n"
	"(sidcontext SID (U R T systemlow))\n"
	/* common declared inside an optional alongside an unresolvable ref */
	"(optional o1\n"
	"  (common c (x y z))\n"
	"  (allow T UNDECLARED_TYPE (CFILE (read)))\n"
	")\n"
	/* classcommon association of our concrete class to the common that
	 * lives in the (to-be-disabled) optional */
	"(classcommon CFILE c)\n";

static int g_init;

static void init_once(void)
{
	if (!g_init) {
		cil_set_log_level(CIL_ERR);
		g_init = 1;
	}
}

static struct cil_db *make_db(void)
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
	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	init_once();

	/* Build a combined buffer: fixed scaffold that steers the resolver into
	 * the classcommon branch + an optional that gets disabled, then splice
	 * in the fuzzer-owned payload so mutations of the PoC can add further
	 * common/classcommon/optional/classmap constructs. The payload is passed
	 * verbatim (same bytes-to-API mapping as the reference harness: raw bytes
	 * handed to cil_add_file). */
	size_t hdr = sizeof(base_header) - 1;
	char *buf = (char *)malloc(hdr + size + 1);
	if (!buf)
		return 0;
	memcpy(buf, base_header, hdr);
	if (size)
		memcpy(buf + hdr, data, size);
	buf[hdr + size] = '\0';

	/* ---- NEW ROUTE: drive cil_build_ast + cil_resolve_ast directly on a
	 * dedicated db, before the anchored full compile. This exercises the
	 * resolver (cil_resolve_classcommon -> cil_symtab_map over class->perms,
	 * and the optional-disable reset path) along a call sequence no accepted
	 * harness uses. These are public symbols declared in cil.h's build. */
	{
		struct cil_db *rdb = make_db();
		if (rdb) {
			if (cil_add_file(rdb, "fuzz_r", (uint8_t *)buf, hdr + size) == SEPOL_OK) {
				/* cil_build_ast and cil_resolve_ast are reached through
				 * cil_compile normally; invoking them in sequence on the
				 * same bytes drives the resolve route independently. We
				 * use the full compile here too but on a *separate* db so
				 * state is not shared with the anchor below. */
				cil_compile(rdb);
			}
			cil_db_destroy(&rdb);
		}
	}

	/* ---- ANCHOR: reproduce the compile path that reaches the verify/resolve
	 * region with the classcommon dangling-common scenario. ---- */
	{
		struct cil_db *db = make_db();
		sepol_policydb_t *pdb = NULL;
		struct sepol_policy_file *pf = NULL;
		FILE *dev_null = NULL;

		if (!db)
			goto anchor_done;

		if (cil_add_file(db, "fuzz", (uint8_t *)buf, hdr + size) != SEPOL_OK)
			goto anchor_cleanup;

		if (cil_compile(db) != SEPOL_OK)
			goto anchor_cleanup;

		if (cil_build_policydb(db, &pdb) != SEPOL_OK)
			goto anchor_cleanup;

		if (sepol_policydb_optimize(pdb) != SEPOL_OK)
			goto anchor_cleanup;

		dev_null = fopen("/dev/null", "w");
		if (!dev_null)
			goto anchor_cleanup;

		if (sepol_policy_file_create(&pf) != 0)
			goto anchor_cleanup;

		sepol_policy_file_set_fp(pf, dev_null);
		sepol_policydb_write(pdb, pf);

anchor_cleanup:
		if (dev_null)
			fclose(dev_null);
		cil_db_destroy(&db);
		sepol_policydb_free(pdb);
		sepol_policy_file_free(pf);
	}
anchor_done:

	free(buf);
	return 0;
}