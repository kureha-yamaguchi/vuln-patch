#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H2: cil_reset_classperms
 *
 * Root cause: when an optional fails to resolve, cil_reset_ast runs and the
 * reset path for CIL_MAP_PERM / classperms only resets list *contents* and
 * keeps borrowed list items pointing at cil_classperms(_set) structs that are
 * destroyed when the classmapping subtree inside the disabled optional is torn
 * down. A later pre-verify pass reads the freed struct.
 *
 * The reference harness maps bytes -> cil_add_file(...,data,size) and runs
 * cil_compile. We keep that exact anchor so the recorded PoC remains a valid
 * seed, but we WRAP the fuzz bytes in a scaffold that puts a classmapping /
 * classpermissionset plus an unresolvable reference inside NESTED optionals,
 * so several reset passes run (the H2 variant). The fuzzer owns the
 * middle/nesting content; we supply the fixed header the dialect needs.
 *
 * We build the policy text in-harness:
 *   <prelude: sids, classes, perms, a top-level classmap + classpermission>
 *   (optional outer
 *      (optional inner
 *         <FUZZ BYTES spliced here>
 *         (type <undeclared-ref>)   ; forces the optional to fail -> disabled
 *      )
 *   )
 *
 * libFuzzer mutations of the PoC flow into the inner optional, varying the
 * classmapping / classpermissionset shapes that get reset and re-resolved.
 */

static const char PRELUDE[] =
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(type security_t)\n"
	"(type unlabeled_t)\n"
	"(class CLASS (read write))\n"
	"(classorder (CLASS))\n"
	"(classmap CMAP (mperm1 mperm2))\n"
	"(classpermission CP)\n"
	"(classpermissionset CP (CLASS (read write)))\n"
	"(classmapping CMAP mperm1 (CLASS (read)))\n";

/* The nested-optional wrapper. The inner optional holds the fuzzed content
 * plus a reference to an undeclared type, forcing disablement -> reset. */
static const char OPT_OPEN[] =
	"(optional opt_outer\n"
	"  (optional opt_inner\n";

static const char OPT_CLOSE[] =
	"\n    (typeattributeset nonexistent_attr (undeclared_type_zzz))\n"
	"  )\n"
	")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	char *buf = NULL;
	size_t total;

	cil_set_log_level(CIL_ERR);

	/* Build the combined policy text. */
	total = sizeof(PRELUDE) - 1
	      + sizeof(OPT_OPEN) - 1
	      + size
	      + sizeof(OPT_CLOSE) - 1;

	buf = (char *)malloc(total + 1);
	if (buf == NULL)
		return 0;

	{
		size_t off = 0;
		memcpy(buf + off, PRELUDE, sizeof(PRELUDE) - 1);
		off += sizeof(PRELUDE) - 1;
		memcpy(buf + off, OPT_OPEN, sizeof(OPT_OPEN) - 1);
		off += sizeof(OPT_OPEN) - 1;
		if (size) {
			memcpy(buf + off, data, size);
			off += size;
		}
		memcpy(buf + off, OPT_CLOSE, sizeof(OPT_CLOSE) - 1);
		off += sizeof(OPT_CLOSE) - 1;
		buf[off] = '\0';
		total = off;
	}

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, total) != SEPOL_OK)
		goto exit;

	/* cil_compile runs: build_ast -> resolve_ast (optional disabled ->
	 * cil_reset_ast -> cil_reset_class -> cil_reset_classperms) ->
	 * cil_post_process -> cil_pre_verify -> __cil_verify_map_class ->
	 * __cil_verify_classperms. This is the H2 route into the region. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	free(buf);
	return 0;
}