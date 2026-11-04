#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4: cil_resolve_classperms — map->map chain classmapping across an optional.
 *
 * Root cause: a classmapping's map-perm classperms list borrows cil_classperms /
 * cil_classperms_set items owned by the classmapping node. When an optional
 * fails to resolve and is disabled, the reset path keeps those borrowed list
 * items while the classmapping subtree inside the disabled optional is
 * destroyed, so cil_resolve_classperms (on the re-resolve pass) and the later
 * pre-verify walk follow dangling pointers.
 *
 * This harness builds a map->map classmapping chain:
 *   - two map classes CM1, CM2 (declared at top level)
 *   - a top-level classmapping CM2 -> CM1  (map perm references another map class)
 *   - an optional holding a classmapping CM1 -> real-class, plus a deliberately
 *     unresolvable statement (reference to an undeclared type) to force the
 *     optional to be disabled, reset and re-resolved.
 *
 * NEW ROUTE vs the reference harness and prior siblings:
 *   - still drives cil_compile (which runs cil_resolve_ast -> resolve_classperms
 *     and cil_post_process -> pre_verify over the map->map chain), but ALSO
 *     diverges by calling cil_write_policy_conf over the resulting db on the
 *     parsed state (a public entry point that walks the AST through
 *     cil_block_te_rules_to_policy -> cil_tree_walk, a route into the region
 *     distinct from the pre-verify path). The reference harness never calls
 *     cil_write_policy_conf; prior siblings in this set do not drive the
 *     map->map classmapping chain through it.
 *
 * The fuzzer owns the names and ordering: we splice fuzz bytes into the
 * identifier fields and append the raw payload, keeping the PoC usable as a
 * seed (bytes flow into cil_add_file unmodified as the tail).
 */

/* Build a CIL fragment with fuzzer-controlled identifier tokens. */
static char *build_policy(const uint8_t *data, size_t size, size_t *out_len)
{
	/* Carve two short identifier fragments from the head of the input to
	 * let the fuzzer vary names/scoping while keeping valid tokens. */
	char id1[16];
	char id2[16];
	size_t i, n;

	n = 0;
	for (i = 0; i < size && n < sizeof(id1) - 1; i++) {
		unsigned char c = data[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9')) {
			id1[n++] = (char)c;
		} else if (c == 0) {
			break;
		}
	}
	id1[n] = '\0';
	if (n == 0) {
		strcpy(id1, "p1");
	}

	n = 0;
	for (; i < size && n < sizeof(id2) - 1; i++) {
		unsigned char c = data[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9')) {
			id2[n++] = (char)c;
		} else if (c == 0) {
			break;
		}
	}
	id2[n] = '\0';
	if (n == 0) {
		strcpy(id2, "p2");
	}

	/* Fixed scaffold that steers resolution into the map->map classperms
	 * chain across a failing optional. */
	static const char header[] =
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(type real_t)\n"
		"(class CLS (read write))\n";

	/* Two map classes with fuzzer-named perms, a top-level map->map
	 * classmapping, and an optional with a map->real classmapping plus an
	 * unresolvable reference to force disable+reset+re-resolve. */
	char scaffold[1024];
	int slen = snprintf(scaffold, sizeof(scaffold),
		"(classmap CM1 (%s))\n"
		"(classmap CM2 (%s))\n"
		"(classmapping CM2 %s (CM1 (%s)))\n"
		"(optional OPT\n"
		"  (classmapping CM1 %s (CLS (read)))\n"
		"  (typeattributeset UNDEF_ATTR (UNDECLARED_TYPE))\n"
		")\n",
		id1, id2, id2, id1, id1);
	if (slen < 0) {
		slen = 0;
	}

	size_t total = sizeof(header) - 1 + (size_t)slen + size + 1;
	char *buf = (char *)malloc(total + 1);
	if (!buf) {
		return NULL;
	}

	size_t off = 0;
	memcpy(buf + off, header, sizeof(header) - 1);
	off += sizeof(header) - 1;
	memcpy(buf + off, scaffold, (size_t)slen);
	off += (size_t)slen;
	/* Append raw fuzz payload so the recorded PoC remains a valid seed and
	 * mutations continue to feed the parser directly. */
	if (size > 0) {
		memcpy(buf + off, data, size);
		off += size;
	}
	buf[off] = '\0';

	*out_len = off;
	return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	char *policy = NULL;
	size_t policy_len = 0;
	char *conf = NULL;
	size_t conf_len = 0;

	cil_set_log_level(CIL_ERR);

	policy = build_policy(data, size, &policy_len);
	if (!policy) {
		return 0;
	}

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, 0);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)policy, policy_len) != SEPOL_OK) {
		goto exit;
	}

	/* Drives cil_resolve_ast (resolve_classmapping -> resolve_classperms over
	 * the map->map chain, with the optional disabled and the AST reset/re-
	 * resolved) and cil_post_process -> cil_pre_verify -> __cil_verify_map_class
	 * -> __cil_verify_classperms. */
	if (cil_compile(db) != SEPOL_OK) {
		goto exit;
	}

	/* NEW ROUTE: emit the policy.conf form of the compiled db. This walks the
	 * AST (including the map->map classmapping state) via
	 * cil_block_te_rules_to_policy -> cil_tree_walk, a region entry the
	 * reference harness never exercises. */
	if (cil_write_policy_conf(db, &conf, &conf_len) == SEPOL_OK) {
		free(conf);
		conf = NULL;
	}

exit:
	cil_db_destroy(&db);
	free(policy);
	return 0;
}