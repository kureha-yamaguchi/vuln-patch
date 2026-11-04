#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4: cil_resolve_classperms — map->map classmapping chain across an optional.
 *
 * Anchor: feed (data, size) to cil_add_file exactly as the reference harness
 * does, then run cil_compile, which drives the second resolve pass (after an
 * optional is disabled and the AST reset/re-resolved) through
 * cil_resolve_classmapping -> cil_resolve_classperms_list ->
 * cil_resolve_classperms, as well as the pre-verify walk that lands in
 * __cil_verify_classperms.
 *
 * Exploration / new route: before the anchored compile of the raw PoC bytes,
 * we build a SECOND, independent cil_db from an in-harness scaffold that
 * splices some fuzz bytes into a map->map classmapping chain spanning an
 * optional that fails to resolve. That compile exercises the resolve path with
 * a map-class whose classperms reference another map class, a route the
 * accepted harnesses do not drive. We additionally call cil_write_policy_conf
 * (not in the accepted-harness call list) on a successfully compiled db to open
 * a distinct public entry point into the region.
 */

static void run_compile_raw(const uint8_t *data, size_t size)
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

	if (cil_add_file(db, "fuzz", (const char *)data, size) != SEPOL_OK)
		goto out;

	if (cil_compile(db) != SEPOL_OK)
		goto out;

	/* New public route into the region: dump policy conf. */
	{
		FILE *dev_null = fopen("/dev/null", "w");
		if (dev_null != NULL) {
			cil_write_policy_conf(dev_null, db);
			fclose(dev_null);
		}
	}

out:
	cil_db_destroy(&db);
}

/*
 * Build the H4 variant container: two map classes, a top-level classmapping
 * that chains CM2 -> CM1 (map->map), and a classmapping inside an optional that
 * references an undeclared type to force the optional's disablement and an
 * AST reset/re-resolve.  Fuzz bytes are spliced into the identifier fields so
 * libFuzzer owns the names and ordering.
 */
static void sanitize_ident(char *s, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '_'))
			s[i] = 'a' + (c % 26);
	}
}

static void run_compile_variant(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	char n1[9], n2[9], perm[9], undef[9];
	char *policy = NULL;
	int needed;
	size_t cap;

	/* Carve four identifiers from the fuzz bytes; give the fuzzer the range. */
	memset(n1, 0, sizeof(n1));
	memset(n2, 0, sizeof(n2));
	memset(perm, 0, sizeof(perm));
	memset(undef, 0, sizeof(undef));

	{
		size_t avail = size;
		const uint8_t *p = data;
		size_t take;

		take = avail < 4 ? avail : 4;
		memcpy(n1, p, take); p += take; avail -= take;
		take = avail < 4 ? avail : 4;
		memcpy(n2, p, take); p += take; avail -= take;
		take = avail < 4 ? avail : 4;
		memcpy(perm, p, take); p += take; avail -= take;
		take = avail < 4 ? avail : 4;
		memcpy(undef, p, take); p += take; avail -= take;
	}

	if (n1[0] == '\0')   strcpy(n1, "CM1");
	if (n2[0] == '\0')   strcpy(n2, "CM2");
	if (perm[0] == '\0') strcpy(perm, "mp");
	if (undef[0] == '\0') strcpy(undef, "nope_t");

	sanitize_ident(n1, strlen(n1));
	sanitize_ident(n2, strlen(n2));
	sanitize_ident(perm, strlen(perm));
	sanitize_ident(undef, strlen(undef));

	cap = 1024 + strlen(n1) + strlen(n2) + strlen(perm) + strlen(undef);
	policy = (char *)malloc(cap);
	if (!policy)
		return;

	needed = snprintf(policy, cap,
		"(class file (read))\n"
		"(classorder (file))\n"
		"(classmap %s (%s))\n"
		"(classmap %s (%s))\n"
		"(classmapping %s %s (%s (%s)))\n"
		"(optional opt\n"
		"  (classmapping %s %s (file (read)))\n"
		"  (typeattributeset t (%s))\n"
		")\n",
		n1, perm,
		n2, perm,
		/* top-level map->map: CM2's perm maps to CM1's perm */
		n2, perm, n1, perm,
		/* inside optional: CM1's perm maps to real class file */
		n1, perm,
		/* unresolvable ref forces optional disablement */
		undef);

	if (needed <= 0 || (size_t)needed >= cap) {
		free(policy);
		return;
	}

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, 0);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "variant", policy, (size_t)needed) == SEPOL_OK)
		(void)cil_compile(db);

	cil_db_destroy(&db);
	free(policy);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	/* Exploration route first: drive a map->map classmapping chain across a
	 * failing optional so cil_resolve_classperms runs on the re-resolve pass. */
	run_compile_variant(data, size);

	/* Anchor: feed PoC bytes to the API exactly as the reference harness does. */
	run_compile_raw(data, size);

	return 0;
}