#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H1: drive execution into __cil_verify_classperms via the SET branch
 * (classpermission / classpermissionset) during cil_pre_verify's tree walk.
 *
 * Byte-to-API mapping for the PoC is kept EXACTLY as the reference harness:
 * the raw (data, size) is handed to cil_add_file unchanged (no prefix, no
 * length header, no re-encoding), so the recorded PoC still reaches the
 * anchored cil_compile -> cil_post_process -> cil_pre_verify path.
 *
 * NEW ROUTE: before the anchored compile, we build a *second* in-memory CIL
 * source from carved fuzz bytes that defines a (class ...)(classpermission cp)
 * (classpermissionset cp (...)) so the pre_verify walk enters
 * __cil_verify_classpermission -> __cil_verify_classperms on the SET branch,
 * a sibling of the PoC's MAP-PERM branch. The classpermissionset body / class
 * / perm names are owned by the fuzzer.
 */

static void run_compile(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;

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

	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
		goto exit;

	/* Anchored call: cil_compile -> cil_post_process -> cil_pre_verify ->
	 * tree walk -> __cil_verify_classpermission/__cil_verify_map_class ->
	 * __cil_verify_classperms. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
}

/* Build a classpermissionset-based scaffold whose body is carved from the
 * fuzz bytes. Names/body are not clamped: whole byte range is handed to the
 * parser so the SET branch of __cil_verify_classperms sees fuzzer-controlled
 * references. */
static void run_set_variant(const uint8_t *data, size_t size)
{
	/* carve a name token and a body from the fuzz bytes */
	size_t name_len = (size > 0) ? (data[0] % 24) + 1 : 1;
	if (name_len > size)
		name_len = size;

	const uint8_t *body = (size > name_len) ? data + name_len : data;
	size_t body_len = (size > name_len) ? size - name_len : 0;

	/* sanitize a name: only keep token-ish chars, else fall back */
	char name[32];
	size_t n = 0;
	for (size_t i = 0; i < name_len && n < sizeof(name) - 1; i++) {
		uint8_t c = data[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '_')
			name[n++] = (char)c;
	}
	if (n == 0) {
		name[n++] = 'c';
		name[n++] = 'p';
	}
	name[n] = '\0';

	static const char *pre =
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(class CLS (read write))\n"
		"(classpermission ";
	static const char *mid1 = ")\n(classpermissionset ";
	/* splice fuzz body as the raw set expression tail */
	static const char *mid2 = " (CLS (";
	static const char *post = ")))\n";

	size_t cap = strlen(pre) + n + strlen(mid1) + n + strlen(mid2) +
		     body_len + strlen(post) + 1;
	char *src = (char *)malloc(cap);
	if (!src)
		return;

	size_t off = 0;
	memcpy(src + off, pre, strlen(pre)); off += strlen(pre);
	memcpy(src + off, name, n); off += n;
	memcpy(src + off, mid1, strlen(mid1)); off += strlen(mid1);
	memcpy(src + off, name, n); off += n;
	memcpy(src + off, mid2, strlen(mid2)); off += strlen(mid2);

	/* splice fuzzer-owned body bytes directly into the set expression */
	if (body_len) {
		memcpy(src + off, body, body_len);
		off += body_len;
	}
	memcpy(src + off, post, strlen(post)); off += strlen(post);
	src[off] = '\0';

	run_compile((const uint8_t *)src, off);

	free(src);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	/* NEW ROUTE FIRST: drive the fuzz bytes through a classpermissionset
	 * scaffold so the SET branch of __cil_verify_classperms is exercised
	 * before the anchored call. On the fixed build (where the known UAF is
	 * gone) this lets the fuzzer explore the SET verification path. */
	run_set_variant(data, size);

	/* ANCHOR: feed the raw PoC bytes to cil_add_file EXACTLY as the
	 * reference harness does (no prefix, no length header, no re-encoding),
	 * so the recorded PoC still reaches __cil_verify_classperms via the
	 * map-perm path. */
	run_compile(data, size);

	return 0;
}