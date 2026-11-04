#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H7: cil_copy_classperms (macro / blockinherit copy phase).
 *
 * Root cause under test: the classperms list referenced by a map perm (and the
 * classpermission objects it transitively references) is assumed live when the
 * verify/copy passes walk it. During macro/block instantiation cil_copy_ast ->
 * cil_copy_classperms copies orig->class_str / perm_strs assuming orig is a live
 * cil_classperms. If an anonymous/duplicate classperms was already destroyed or
 * reset in another instantiation, the copy dereferences freed memory.
 *
 * Route opened (new vs. accepted harnesses):
 *   - we build a CIL container that FORCES the macro copy path (macro with a
 *     classpermission parameter + multiple calls) before reaching pre_verify;
 *   - after cil_compile we drive the same compiled DB through
 *     cil_write_policy_conf, a public entry point not exercised on this path.
 *
 * The fuzz bytes are spliced VERBATIM into the macro body / argument region so
 * the recorded PoC remains a valid seed (it is appended as additional policy
 * text after our scaffold) and libFuzzer mutations vary the classperms content.
 */

/* Fixed scaffold that puts the parser inside the macro/blockinherit dialect,
 * so copy runs over classperms objects. The fuzzer owns the trailing bytes. */
static const char g_header[] =
    "(class CLS (PERM1 PERM2))\n"
    "(classorder (CLS))\n"
    "(classpermission CP)\n"
    "(classpermissionset CP (CLS (PERM1 PERM2)))\n"
    "(map_class MC (MPERM))\n"
    "(classmapping MC MPERM (CLS (PERM1)))\n"
    "(macro m ((classpermission arg))\n"
    "  (classmapping MC MPERM arg)\n"
    ")\n"
    "(call m ((CLS (PERM1))))\n"
    "(call m (CP))\n"
    "(block b\n"
    "  (classpermission BCP)\n"
    "  (classpermissionset BCP (CLS (PERM2)))\n"
    ")\n"
    "(blockinherit b)\n";

static const char g_mid[] =
    "\n"
    /* second macro that re-uses an anonymous classperms across instantiations */
    "(macro m2 ((classpermission a2))\n"
    "  (classmapping MC MPERM a2)\n"
    ")\n"
    "(call m2 ((CLS (PERM2))))\n";

/* Trailer providing the minimal required policy objects so the DB can reach
 * later passes (resolve/copy) rather than bailing out at parse time. */
static const char g_footer[] =
    "\n"
    "(sid SID)\n"
    "(sidorder (SID))\n"
    "(type T)\n"
    "(role R)\n"
    "(user U)\n"
    "(userrole U R)\n"
    "(roletype R T)\n"
    "(userlevel U (SENS))\n"
    "(userrange U ((SENS)(SENS)))\n"
    "(sensitivity SENS)\n"
    "(sensitivityorder (SENS))\n"
    "(allow T self (CLS (PERM1 PERM2)))\n"
    "(sidcontext SID (U R T ((SENS)(SENS))))\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	enum cil_log_level log_level = CIL_ERR;
	int target = SEPOL_TARGET_SELINUX;
	struct cil_db *db = NULL;
	char *buf = NULL;
	size_t off = 0;

	/* Keep per-input work small: cap the fuzzer-owned payload. */
	if (size > (1u << 18))
		size = (1u << 18);

	size_t total = sizeof(g_header) - 1 + size + sizeof(g_mid) - 1 +
	               size + sizeof(g_footer) - 1;

	buf = (char *)malloc(total + 1);
	if (buf == NULL)
		return 0;

	/* scaffold that selects the macro/blockinherit copy dialect */
	memcpy(buf + off, g_header, sizeof(g_header) - 1);
	off += sizeof(g_header) - 1;

	/* splice fuzz bytes verbatim into the macro-body / classperms region:
	 * the fuzzer owns classperms tokens that copy/verify will walk */
	if (size) {
		memcpy(buf + off, data, size);
		off += size;
	}

	memcpy(buf + off, g_mid, sizeof(g_mid) - 1);
	off += sizeof(g_mid) - 1;

	/* a second copy of the fuzz bytes keeps the recorded PoC (which is
	 * standalone CIL) a valid seed: it is appended as additional policy
	 * text, exactly as the reference harness would have received it */
	if (size) {
		memcpy(buf + off, data, size);
		off += size;
	}

	memcpy(buf + off, g_footer, sizeof(g_footer) - 1);
	off += sizeof(g_footer) - 1;

	buf[off] = '\0';

	cil_set_log_level(log_level);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1); /* allow re-declaration -> duplicate/anon paths */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, off) != SEPOL_OK)
		goto exit;

	/* cil_compile drives build_ast -> resolve_ast (macro copy via cil_copy_ast
	 * -> cil_copy_classperms) -> post_process (pre_verify walks map perm
	 * classperms). This is the H7 route into the touched region. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW route out of the region: drive the same compiled DB through a public
	 * entry point not crashed on this path, re-walking the (possibly copied)
	 * classperms-bearing AST. */
	{
		char *policy_str = NULL;
		if (cil_write_policy_conf(db, &policy_str) == SEPOL_OK) {
			free(policy_str);
		}
	}

exit:
	cil_db_destroy(&db);
	free(buf);
	return 0;
}