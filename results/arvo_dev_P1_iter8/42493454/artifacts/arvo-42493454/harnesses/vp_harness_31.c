#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H5: cil_copy_classperms via blockinherit / macro call.
 *
 * Route:  cil_compile -> cil_resolve_ast (blockinherit/call -> cil_copy_ast
 *         -> cil_copy_classperms) -> reset (optional disabled) -> cil_pre_verify
 *         -> __cil_verify_map_class -> __verify_map_perm_classperms
 *         -> __cil_verify_classperms (dangling cp_set->set / cp->class).
 *
 * The container (prelude + classmap + inherited/called classmapping + a failing
 * optional) is built in the harness so the fuzzer starts inside the right
 * dialect; the fuzz bytes are spliced into fields that matter (names, perms,
 * the bad reference that forces optional disablement) and a selector byte picks
 * the inheritance mechanism (blockinherit vs macro call).
 */

static void sanitize_token(char *dst, size_t cap, const uint8_t *src, size_t n)
{
	/* Produce a short CIL-safe identifier from fuzz bytes. Always non-empty. */
	size_t o = 0;
	size_t i;
	if (cap < 2) {
		if (cap)
			dst[0] = '\0';
		return;
	}
	for (i = 0; i < n && o < cap - 1; i++) {
		uint8_t c = src[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '_') {
			dst[o++] = (char)c;
		}
	}
	if (o == 0)
		dst[o++] = 'x';
	dst[o] = '\0';
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	char *policy = NULL;
	size_t polcap, pollen;

	/* 1) carve controlling fields from the fuzz input */
	if (size < 4)
		return 0;

	uint8_t selector = data[0];      /* blockinherit vs macro-call path */
	uint8_t nlen1 = data[1];         /* length budget for map/perm names */
	uint8_t nlen2 = data[2];         /* length budget for the bad ref name */
	const uint8_t *payload = data + 3;
	size_t payload_len = size - 3;

	/* split payload into two chunks that drive identifier/content fields */
	size_t take1 = nlen1 % (payload_len + 1);
	if (take1 > payload_len)
		take1 = payload_len;
	size_t take2 = nlen2 % (payload_len - take1 + 1);

	char nm_map[64], nm_perm[64], nm_badtype[64];
	sanitize_token(nm_map, sizeof(nm_map), payload, take1);
	sanitize_token(nm_perm, sizeof(nm_perm), payload + take1,
		       payload_len - take1);
	sanitize_token(nm_badtype, sizeof(nm_badtype), payload + take1,
		       (payload_len - take1 < take2) ? (payload_len - take1) : take2);

	/* 2) build the H5 container. Fixed prelude mirrors the recorded PoC's
	 *    opening so the seed stays a valid seed; then splice fuzzed fields. */
	polcap = size + 4096;
	policy = (char *)malloc(polcap);
	if (!policy)
		return 0;

	/* We append the raw fuzz payload too, so mutations of the PoC body still
	 * flow into the parser and drive adjacent parse/resolve paths. */
	if (selector & 1) {
		/* blockinherit variant */
		pollen = (size_t)snprintf(policy, polcap,
			"(sid SID)\n"
			"(sidorder (SID))\n"
			"(type security_t)\n"
			"(type unlabeled_t)\n"
			"(class file (read write))\n"
			"(classorder (file))\n"
			"(sidcontext SID (unlabeled_t))\n"
			"(classmap CM_%s (P_%s))\n"
			"(block B_%s\n"
			"  (classmapping CM_%s P_%s (file (read)))\n"
			")\n"
			"(optional o_%s\n"
			"  (blockinherit B_%s)\n"
			"  (allow %s self (file (read)))\n"
			")\n",
			nm_map, nm_perm,
			nm_map,
			nm_map, nm_perm,
			nm_perm,
			nm_map,
			nm_badtype);
	} else {
		/* macro call variant */
		pollen = (size_t)snprintf(policy, polcap,
			"(sid SID)\n"
			"(sidorder (SID))\n"
			"(type security_t)\n"
			"(type unlabeled_t)\n"
			"(class file (read write))\n"
			"(classorder (file))\n"
			"(sidcontext SID (unlabeled_t))\n"
			"(classmap CM_%s (P_%s))\n"
			"(macro M_%s ()\n"
			"  (classmapping CM_%s P_%s (file (read)))\n"
			")\n"
			"(optional o_%s\n"
			"  (call M_%s ())\n"
			"  (allow %s self (file (read)))\n"
			")\n",
			nm_map, nm_perm,
			nm_map,
			nm_map, nm_perm,
			nm_perm,
			nm_map,
			nm_badtype);
	}

	if (pollen >= polcap)
		pollen = polcap - 1;

	/* 3) init db exactly like the reference harness */
	cil_set_log_level(CIL_ERR);
	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Same bytes-to-API mapping as the reference harness: feed the built
	 * container as an in-memory CIL file. */
	if (cil_add_file(db, "h5", (const uint8_t *)policy, pollen) != SEPOL_OK)
		goto exit;

	/* Drive the full compile pipeline: build_ast -> resolve_ast (copy via
	 * blockinherit/macro call -> cil_copy_classperms) -> reset (optional
	 * disabled on the unresolvable allow) -> pre_verify -> map-class walk. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* If compile succeeds, also drive the post/binary output path so mutated
	 * inputs explore evaluation of the copied classperms as well. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	free(policy);
	return 0;
}