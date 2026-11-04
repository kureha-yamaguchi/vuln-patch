#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H2: cil_reset_classperms sibling route.
 *
 * Anchor: feed (data,size) to cil_add_file + cil_compile exactly as the
 * reference harness does, so the recorded PoC still drives the known
 * resolve/reset/pre-verify path that reaches __cil_verify_classperms through
 * the dangling cil_classperms_set.
 *
 * New route: before the anchored cil_compile, prepend a synthetic nested-
 * optional scaffold to the SAME fuzz bytes and compile it in a separate db
 * via cil_write_policy_conf (a public entry point not used by earlier
 * harnesses). This drives multiple resolve/reset passes (nested optionals,
 * each with an unresolvable reference) through cil_reset_ast ->
 * cil_reset_class -> cil_symtab_map -> cil_reset_classperms, exercising the
 * reset-side ownership assumption that H2 targets.
 */

static void run_db(const uint8_t *buf, size_t len)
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

	/* New route: emit a policy.conf text form, driving cil_write_policy_conf
	 * (a public entry point no earlier harness invokes). */
	{
		FILE *dn = fopen("/dev/null", "w");
		if (dn != NULL) {
			cil_write_policy_conf(dn, db);
			fclose(dn);
		}
	}

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/* --- ANCHOR: exact reference mapping of the PoC bytes to the API. --- */
	run_db(data, size);

	/* --- EXPLORE: H2 nested-optional reset scaffold wrapping the fuzz bytes.
	 * Multiple nested optionals each containing an unresolvable reference
	 * force several resolve->reset passes (cil_reset_ast -> cil_reset_class
	 * -> cil_symtab_map -> cil_reset_classperms) while classmapping /
	 * classpermissionset nodes with borrowed classperms live across the
	 * reset. The fuzz bytes are spliced in verbatim as additional CIL. --- */
	if (size >= 1 && size < (size_t)(1 << 20)) {
		unsigned depth = (unsigned)(data[0] & 0x7) + 2; /* 2..9 */
		const char *prelude =
			"(class CL (p1 p2))\n"
			"(classorder (CL))\n"
			"(classmap cm (mp))\n"
			"(classpermission namedcp)\n";
		size_t preln = strlen(prelude);

		/* opener/closer for one optional level */
		char open_buf[64];
		size_t total = preln;
		/* account for per-level opener text + closer paren */
		size_t per_open = 0;
		{
			/* fixed-ish opener template length per level */
			per_open = (size_t)snprintf(open_buf, sizeof(open_buf),
				"(optional o%u (type undef_t_%u)\n", 0u, 0u);
		}
		total += depth * (per_open + 1); /* opener + ')' */
		/* inner body: a classmapping + classpermissionset referencing the
		 * named structures, plus the raw fuzz payload. */
		const char *inner =
			"(classmapping cm mp (CL (p1)))\n"
			"(classpermissionset namedcp (CL (p2)))\n";
		size_t innerln = strlen(inner);
		total += innerln;
		total += size; /* raw fuzz bytes */
		total += 64;   /* slack */

		char *scaffold = (char *)malloc(total + 1);
		if (scaffold != NULL) {
			size_t off = 0;
			memcpy(scaffold + off, prelude, preln);
			off += preln;

			unsigned i;
			for (i = 0; i < depth; i++) {
				int n = snprintf(scaffold + off, total + 1 - off,
					"(optional o%u (type undef_t_%u)\n", i, i);
				if (n < 0 || (size_t)n >= total + 1 - off)
					break;
				off += (size_t)n;
			}

			if (off + innerln <= total) {
				memcpy(scaffold + off, inner, innerln);
				off += innerln;
			}

			/* splice the raw fuzz bytes as further CIL statements */
			if (off + size <= total) {
				memcpy(scaffold + off, data, size);
				off += size;
			}
			if (off < total) {
				scaffold[off++] = '\n';
			}

			/* close the optionals */
			for (i = 0; i < depth && off < total; i++) {
				scaffold[off++] = ')';
			}
			if (off < total)
				scaffold[off++] = '\n';

			scaffold[off] = '\0';

			run_db((const uint8_t *)scaffold, off);
			free(scaffold);
		}
	}

	return 0;
}