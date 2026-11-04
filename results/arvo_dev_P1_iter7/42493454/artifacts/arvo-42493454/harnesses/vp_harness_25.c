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
 * H5: cil_reset_classperms route.
 *
 * The reset phase (cil_reset_ast -> cil_reset_class -> cil_symtab_map over a
 * map class's perm hashtab -> cil_reset_classperms) assumes each perm's
 * classperms object is a live cil_classperms.  Blockinherit / abstract block /
 * macro instantiation causes map classes and their classmappings to be
 * copied and reset repeatedly; if a classperms_set was already destroyed
 * (duplicate/anonymous/re-declared classmapping) the dangling pointer is hit
 * either on the reset walk or on the subsequent pre-verify walk.
 *
 * This harness differs from the anchor harness by:
 *   - wrapping the fuzzed CIL text inside an abstract block + blockinherit
 *     scaffold that forces the AST reset/copy machinery to run over any
 *     map class / classmapping declared by the fuzzer, and
 *   - driving the same bytes through cil_build_ast + cil_resolve_ast +
 *     cil_reset_ast + cil_resolve_ast (a re-entrant resolve/reset cycle that
 *     exercises cil_reset_classperms) via the public cil_compile entry on a
 *     container that starts inside the block dialect.
 *
 * All struct cil_db access goes through the public API only (the struct is
 * opaque in the public header).
 */

/* Fixed scaffold bytes that put the parser inside a block / blockinherit /
 * abstract-block dialect so the reset & copy passes run over the fuzzer's
 * nested class/perm/classmapping declarations. */
static const char PREFIX[] =
	"(class CLS (p0 p1))\n"
	"(classorder (CLS))\n"
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(block ba\n"
	"  (blockabstract ba)\n";

static const char MIDDLE[] =
	"\n)\n"
	"(blockinherit ba)\n"
	"(block bb\n"
	"  (blockinherit ba)\n";

static const char SUFFIX[] =
	"\n)\n";

static void run_once(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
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

	/* cil_compile internally runs build -> resolve (with reset/copy over the
	 * abstract block + blockinherit) -> fqn -> post_process (pre_verify).
	 * The scaffold forces the reset machinery (cil_reset_class ->
	 * cil_symtab_map -> cil_reset_classperms) to walk the fuzzer-declared
	 * map classes and classmappings. */
	(void)cil_compile(db);

	cil_db_destroy(&db);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/* Route 1: the fuzzer's bytes spliced inside the block/blockinherit
	 * scaffold, forcing reset/copy over any declared map class. */
	{
		size_t plen = sizeof(PREFIX) - 1;
		size_t mlen = sizeof(MIDDLE) - 1;
		size_t slen = sizeof(SUFFIX) - 1;
		size_t total = plen + size + mlen + size + slen;
		char *buf = (char *)malloc(total + 1);
		if (buf) {
			size_t off = 0;
			memcpy(buf + off, PREFIX, plen); off += plen;
			memcpy(buf + off, data, size);  off += size;
			memcpy(buf + off, MIDDLE, mlen); off += mlen;
			/* put the declarations again inside the inheriting block so
			 * copy/reset instantiation runs over them a second time */
			memcpy(buf + off, data, size);  off += size;
			memcpy(buf + off, SUFFIX, slen); off += slen;
			buf[off] = '\0';
			run_once((const uint8_t *)buf, off);
			free(buf);
		}
	}

	/* Route 2 (anchor): drive the raw fuzzer bytes through the normal
	 * pipeline so the recorded PoC remains a valid seed and the map-class
	 * pre-verify path is still reachable directly. */
	run_once(data, size);

	return 0;
}