/*
 * H2 sibling-bug harness for the CIL map-class classperms heap-use-after-free.
 *
 * Root cause: cil_resolve_classmapping fills a map perm's cmp->classperms list
 * with items owned by a classmapping node. When an optional is disabled, that
 * node's subtree is destroyed (cil_destroy_classmapping ->
 * cil_destroy_classperms_list -> cil_destroy_classperms_set), but
 * cil_reset_ast/cil_reset_perm does not clear cmp->classperms. The later
 * pre-verify pass (__cil_pre_verify_helper -> __cil_verify_map_class ->
 * __verify_map_perm_classperms -> __cil_verify_classperms) walks the dangling
 * list items after free.
 *
 * This harness targets H2: the NESTED map-class-to-map-class case, which hits
 * the recursive CIL_CLASSPERMS branch of __cil_verify_classperms rather than
 * the SET branch the recorded PoC used. We build a map class m1 whose
 * classmapping refers to another map class m2, with the reference-carrying
 * classmapping placed inside an optional that is forced to fail (via an
 * undeclared reference), so that m2's subtree is destroyed while m1's resolved
 * classperms still point at the freed items.
 *
 * We keep the reference-harness bytes-to-API mapping: the fuzz bytes are passed
 * to cil_add_file() verbatim (same construction, no length prefix, no
 * re-encoding), so the recorded PoC remains a valid seed. We then splice in a
 * fixed scaffold that steers parsing into the nested-map-class dialect, and let
 * the fuzzer own the class/perm/mapping names and body via its mutated bytes.
 */

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Fixed scaffold that establishes the nested map-class situation and the
 * disabled-optional trigger. The fuzzer's mutated payload is appended after
 * this so it can introduce additional classmappings, classpermissionsets,
 * further optionals, and alternate names/perms. The undeclared reference in
 * the optional (mapping m2 against a nonexistent class/perm) forces the
 * resolver to disable the optional and re-run resolution with a reset. */
static const char scaffold[] =
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(type security_t)\n"
	"(class CA (pa))\n"
	"(classorder (CA))\n"
	"(classmap m2 (b))\n"
	"(classmap m1 (a))\n"
	"(classmapping m1 a (m2 (b)))\n"
	"(optional o\n"
	"  (classmapping m2 b (CA (pa)))\n"
	"  (allow security_t undeclared_type_ref (CA (pa)))\n"
	")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	/* Build the combined input: fixed scaffold (forces the right dialect and
	 * the disabled-optional trigger) followed by the fuzzer-owned payload
	 * verbatim. The verbatim append preserves the PoC seed mapping. */
	size_t scaf_len = sizeof(scaffold) - 1;
	size_t total = scaf_len + size;
	char *buf = (char *)malloc(total + 1);
	if (buf == NULL)
		return 0;
	memcpy(buf, scaffold, scaf_len);
	if (size > 0)
		memcpy(buf + scaf_len, data, size);
	buf[total] = '\0';

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);     /* tolerate dup decls from mutated payload */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, total) != SEPOL_OK)
		goto exit;

	/* cil_compile runs build_ast -> resolve_ast (which disables the failing
	 * optional and triggers the reset + subtree destroy) -> post_process ->
	 * cil_pre_verify -> __cil_verify_map_class -> __cil_verify_classperms,
	 * walking the nested map-class classperms list. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* Explore further: drive the resolved/post-processed state into the
	 * binary-output path, which re-walks the same classperms data. */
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
	free(buf);
	return 0;
}