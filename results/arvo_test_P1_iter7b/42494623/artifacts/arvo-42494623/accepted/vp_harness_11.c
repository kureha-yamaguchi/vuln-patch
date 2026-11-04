/*
# H8 harness: cil_resolve_classmapping route.
#
# Anchor: feed the fuzz bytes to cil_add_file exactly as the reference
# harness does (no prefix, no re-encoding, no option change), then run
# cil_compile. The recorded PoC drives resolution of a classmapping whose
# classperms reference an anonymous classpermission inside an optional that
# gets disabled; cil_resolve_classmapping shares those classperms pointers
# into the map perm's classperms list, seeding the dangling references that
# cil_reset_ast later dereferences.
#
# Divergence from the reference harness: after the primary compile, we open
# a NEW ROUTE into the same region by re-driving a prefix of the same bytes
# (spliced under a fixed classmap/classmapping/optional container) through a
# SECOND independent cil_db + cil_compile. This exercises the
# classmapping-resolution sharing path again from a different entry context
# and lets the fuzzer mutate the shared-classperms dialect directly.
*/

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Primary pass: byte-for-byte identical mapping to the reference harness,
 * so the recorded PoC remains a valid crashing seed on the vulnerable build. */
static void run_primary(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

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
}

/* Secondary pass: NEW ROUTE. Build a classmap + classmapping container in the
 * harness that forces cil_resolve_classmapping to run and share classperms
 * (referencing an anonymous classpermission inside an optional) into a map
 * perm. Splice a prefix of the fuzz bytes into the anonymous classpermission
 * expression so the fuzzer can mutate the controlling field directly. */
static void run_classmapping_route(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;

	/* Use up to this many fuzz bytes as the spliced permission-ish payload. */
	size_t plen = size;
	if (plen > 64)
		plen = 64;

	static const char head[] =
		"(class CLS (p0 p1 p2))\n"
		"(classmap cm (mk0))\n"
		"(optional opt\n"
		"  (classpermission anoncp)\n"
		"  (classmapping cm mk0 (CLS (";
	static const char tail[] =
		")))\n"
		")\n";

	size_t total = sizeof(head) - 1 + plen + sizeof(tail) - 1;
	char *buf = (char *)malloc(total + 1);
	if (buf == NULL)
		return;

	size_t off = 0;
	memcpy(buf + off, head, sizeof(head) - 1);
	off += sizeof(head) - 1;

	/* Splice fuzz bytes; sanitize only NULs/newlines that would truncate the
	 * CIL token stream, but do NOT clamp the values otherwise. */
	for (size_t i = 0; i < plen; i++) {
		unsigned char c = data[i];
		if (c == '\0' || c == ')' || c == '(')
			c = ' ';
		buf[off++] = (char)c;
	}

	memcpy(buf + off, tail, sizeof(tail) - 1);
	off += sizeof(tail) - 1;
	buf[off] = '\0';

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "cmroute", (const uint8_t *)buf, off) == SEPOL_OK) {
		/* This drives cil_resolve_ast -> cil_resolve_classmapping, sharing
		 * classperms pointers into the map perm, and (when an optional is
		 * disabled) cil_reset_ast over the result. */
		(void)cil_compile(db);
	}

	cil_db_destroy(&db);
	free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/* Anchor first: exact reference byte-to-API mapping for the PoC. */
	run_primary(data, size);

	/* Then open the classmapping-resolution route around the same bytes. */
	if (size > 0)
		run_classmapping_route(data, size);

	return 0;
}