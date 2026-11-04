#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3: __evaluate_map_perm_classperms.
 *
 * Anchor: feed the raw (data, size) fuzz bytes to cil_add_file + cil_compile
 * exactly as the reference harness does, so the recorded PoC reproduces the
 * known heap-use-after-free at __cil_verify_classperms.
 *
 * Explore: on a SECOND cil_db, prepend a synthetic CIL prelude that builds the
 * H3 variant container (classmap to a real kernel class inside a disabled
 * optional), splicing the fuzz bytes into the perm/class name fields. This
 * drives the same bytes through cil_compile -> cil_post_process -> cil_post_db
 * -> __evaluate_map_class -> cil_symtab_map -> __evaluate_map_perm_classperms,
 * a post-db route distinct from the pre-verify route the PoC hits.
 */

static void run_compile(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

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

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	/*
	 * ANCHOR: exact reference byte-to-API mapping. The seeded PoC crashes
	 * the vulnerable build here immediately.
	 */
	run_compile(data, size);

	/*
	 * EXPLORE: build the H3 variant container and splice fuzz bytes into
	 * the perm / class name fields. The fuzzer owns those fields (full
	 * byte range), driving values that violate the borrowed-pointer
	 * assumption in __evaluate_map_perm_classperms during post-db.
	 */
	if (size >= 4) {
		/* Carve two short name tokens from the fuzz bytes. */
		char perm[33];
		char cls[33];
		size_t i, plen, clen;

		plen = (size_t)(data[0] % 16u) + 1u;
		clen = (size_t)(data[1] % 16u) + 1u;
		if (plen > size - 2) plen = size - 2;
		if (clen > size - 2 - plen) clen = size - 2 - plen;

		for (i = 0; i < plen; i++) {
			uint8_t c = data[2 + i];
			/* keep tokens as plausible CIL identifiers */
			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			      (c >= '0' && c <= '9') || c == '_'))
				c = 'a' + (c % 26u);
			perm[i] = (char)c;
		}
		perm[plen] = '\0';
		if (plen == 0) { perm[0] = 'p'; perm[1] = '\0'; }

		for (i = 0; i < clen; i++) {
			uint8_t c = data[2 + plen + i];
			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			      (c >= '0' && c <= '9') || c == '_'))
				c = 'a' + (c % 26u);
			cls[i] = (char)c;
		}
		cls[clen] = '\0';
		if (clen == 0) { cls[0] = 'c'; cls[1] = '\0'; }

		{
			/* Fixed CIL header that selects the H3 branch, plus the
			 * remaining fuzz bytes as a trailing payload so mutations
			 * can grow new statements inside the container. */
			static const char tmpl[] =
				"(sid SID)\n"
				"(sidorder (SID))\n"
				"(class file (read write))\n"
				"(classorder (file))\n"
				"(classmap CM (%s))\n"
				"(optional o\n"
				"  (classmapping CM %s (file (read)))\n"
				"  (typeattributeset nope (undeclared_attr_%s))\n"
				")\n";

			size_t hdrmax = sizeof(tmpl) + 3 * 64 + 1;
			size_t tail_off = 2 + plen + clen;
			size_t tail_len = (tail_off < size) ? (size - tail_off) : 0;
			size_t total = hdrmax + tail_len + 2;
			char *buf = (char *)malloc(total);

			if (buf) {
				int n = snprintf(buf, total, tmpl, perm, perm, cls);
				if (n > 0 && (size_t)n < total) {
					size_t off = (size_t)n;
					if (tail_len > 0 && off + tail_len + 1 < total) {
						buf[off++] = '\n';
						memcpy(buf + off, data + tail_off, tail_len);
						off += tail_len;
					}
					run_compile((const uint8_t *)buf, off);
				}
				free(buf);
			}
		}
	}

	return 0;
}