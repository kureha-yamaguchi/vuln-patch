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

/* Fixed CIL scaffold that puts the library into the map-class / classpermission /
 * classmapping dialect, so the post-db evaluate path
 *   cil_post_db -> __evaluate_map_class -> cil_symtab_map(map->perms,
 *                  __evaluate_map_perm_classperms)
 * is reachable once pre-verify is survived. The fuzzer-controlled payload is
 * spliced in after this header, so mutations vary the perm lists / classmapping
 * bodies that feed cmp->classperms. */
static const char g_prefix[] =
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(class CLASS (perm1 perm2 perm3))\n"
	"(classorder (CLASS))\n"
	"(map class MAP (mperm1 mperm2))\n"
	"(classpermission CP)\n"
	"(classpermissionset CP ((CLASS (perm1 perm2))))\n"
	"(classmapping MAP mperm1 (CLASS (perm1)))\n"
	"(classmapping MAP mperm2 CP)\n";

/* Run one full compile over an in-memory CIL buffer. Returns the cil_compile rc
 * (or a sentinel on setup failure). We deliberately exercise cil_compile which
 * drives cil_post_process -> cil_pre_verify AND cil_post_db (the evaluate path)
 * when pre-verify succeeds. */
static int run_once(const char *buf, size_t len, int multiple_decls)
{
	struct cil_db *db = NULL;
	int rc = -1000;

	cil_db_init(&db);
	if (db == NULL)
		return -1001;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, len) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1002;
	}

	/* cil_compile walks: build_ast -> resolve_ast -> fqn_qualify ->
	 * cil_post_process (cil_pre_verify, cil_post_db [__evaluate_map_class],
	 * cil_post_verify). This is the route into the H3 evaluate site. */
	rc = cil_compile(db);

	cil_db_destroy(&db);
	return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	/* Build the composite buffer: fixed dialect header + fuzzed payload.
	 * The fuzzed payload is appended verbatim (same bytes-to-API mapping as
	 * the reference harness: raw bytes, no re-encoding, no length prefix),
	 * so the recorded PoC remains a valid seed and mutations flow straight
	 * into additional classmapping / map-class / classperms declarations. */
	size_t prefix_len = sizeof(g_prefix) - 1;
	size_t total = prefix_len + size;

	char *buf = (char *)malloc(total + 1);
	if (buf == NULL)
		return 0;

	memcpy(buf, g_prefix, prefix_len);
	if (size)
		memcpy(buf + prefix_len, data, size);
	buf[total] = '\0';

	/* Carve a single control bit from the first byte to flip the
	 * multiple_decls option path (NOT used by the accepted harness set,
	 * which fixes it to 0). Give the fuzzer the whole range of that bit:
	 * with multiple_decls enabled, duplicate/re-declared classmappings are
	 * tolerated at build time and their map-class/classperms state can reach
	 * the post-db evaluate phase instead of dying in pre-verify. */
	int multiple_decls = (size > 0) ? (data[0] & 1) : 0;

	/* Primary route: full compile driving the evaluate path. */
	int rc1 = run_once(buf, total, multiple_decls);

	/* Metamorphic oracle: compiling the identical bytes a second time with
	 * a fresh db MUST yield the same accept/reject decision. cil_compile on
	 * a given input is deterministic for any correct implementation; a
	 * divergence here would indicate lifetime-dependent state leaking
	 * between compiles (process-global corruption) — exactly the class of
	 * defect the classperms UAF belongs to. We only compare the pass/fail
	 * boundary (success vs. non-success), never exact error codes, to avoid
	 * false positives from legitimately differing failure reasons. */
	int rc2 = run_once(buf, total, multiple_decls);

	free(buf);

	if (rc1 == -1001 || rc2 == -1001) {
		/* allocation failure inside cil_db_init: not an oracle signal */
		return 0;
	}

	int ok1 = (rc1 == SEPOL_OK);
	int ok2 = (rc2 == SEPOL_OK);
	if (ok1 != ok2) {
		fprintf(stderr,
			"[oracle:cil_compile_determinism] identical input "
			"compiled to differing success (%d vs %d), rc=%d/%d\n",
			ok1, ok2, rc1, rc2);
		abort();
	}

	return 0;
}