#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a cil_db from the raw fuzz bytes the SAME way the reference harness
 * does (no re-encoding, no prefix), so the recorded PoC remains a valid seed. */
static struct cil_db *build_db_from_bytes(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return NULL;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}
	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	/* ------------------------------------------------------------------
	 * ROUTE A (anchor): feed the PoC bytes EXACTLY as the reference
	 * harness does.  This drives cil_compile -> cil_post_process ->
	 * cil_pre_verify -> __cil_pre_verify_helper, reaching both the
	 * CIL_MAP_CLASS path (__cil_verify_map_class) and the CIL_CLASSPERMISSION
	 * path (__cil_verify_classpermission -> __cil_verify_classperms).
	 * ------------------------------------------------------------------ */
	{
		struct cil_db *db = build_db_from_bytes(data, size);
		if (db != NULL) {
			if (cil_compile(db) == SEPOL_OK) {
				sepol_policydb_t *pdb = NULL;
				if (cil_build_policydb(db, &pdb) == SEPOL_OK) {
					/* ROUTE: drive the policy-conf writer, which
					 * walks the AST via cil_tree_walk /
					 * cil_te_rules_to_policy -- a path the
					 * accepted set does not exercise for this
					 * input shape. */
					FILE *dn = fopen("/dev/null", "w");
					if (dn != NULL) {
						cil_write_policy_conf(dn, db);
						fclose(dn);
					}
					sepol_policydb_free(pdb);
				}
			}
			cil_db_destroy(&db);
		}
	}

	/* ------------------------------------------------------------------
	 * ROUTE B (H1 variant): emit a classpermission / classpermissionset
	 * container ourselves, splicing the fuzz bytes into the field that
	 * matters (the perm/class names and the set contents), so the fuzzer
	 * starts inside the classpermission dialect rather than having to
	 * rediscover it.  This drives __cil_pre_verify_helper's
	 * CIL_CLASSPERMISSION case -> __cil_verify_classpermission ->
	 * __cil_verify_classperms (the SET branch: cp_set->set->classperms),
	 * which the map-class PoC may not exercise.
	 * ------------------------------------------------------------------ */
	if (size >= 1) {
		/* Carve a short, filesystem-/CIL-safe token out of the bytes
		 * to use as class/perm/set names, letting the fuzzer vary it. */
		char tok[32];
		size_t tn = 0;
		for (size_t i = 0; i < size && tn < sizeof(tok) - 1; i++) {
			unsigned char c = data[i];
			if ((c >= 'a' && c <= 'z') ||
			    (c >= 'A' && c <= 'Z') ||
			    (c >= '0' && c <= '9') ||
			    c == '_') {
				tok[tn++] = (char)c;
			}
		}
		if (tn == 0) {
			tok[tn++] = 'a';
		}
		tok[tn] = '\0';

		/* The fixed header makes the library take the classpermission
		 * branch; %s fields are fuzzer-controlled names.  We declare a
		 * class with a perm, a classpermission that is later filled by
		 * a classpermissionset referencing that class/perm, plus a
		 * second classpermissionset referencing the first set so the
		 * SET recursion in __cil_verify_classperms fires. */
		static const char *fmt =
			"(class %s (%s))\n"
			"(classpermission %s)\n"
			"(classpermissionset %s (%s (%s)))\n"
			"(classpermission %s2)\n"
			"(classpermissionset %s2 (%s2))\n";

		/* Also append the raw fuzz bytes verbatim after the scaffold so
		 * the original PoC content still flows through the parser and
		 * can combine with the classpermission declarations. */
		size_t cap = strlen(fmt) + (tn * 10) + size + 64;
		char *buf = (char *)malloc(cap);
		if (buf != NULL) {
			int n = snprintf(buf, cap, fmt,
					 tok, tok,          /* class name, perm */
					 tok,               /* classpermission name */
					 tok, tok, tok,     /* set name, class, perm */
					 tok,               /* classpermission #2 */
					 tok, tok);         /* set #2 name, ref set #1 */
			if (n > 0 && (size_t)n < cap) {
				/* Splice the raw fuzz bytes in after the
				 * scaffold (no re-encoding of those bytes). */
				size_t off = (size_t)n;
				size_t room = cap - off - 1;
				size_t cpy = size < room ? size : room;
				memcpy(buf + off, data, cpy);
				size_t total = off + cpy;
				buf[total] = '\0';

				struct cil_db *db2 =
					build_db_from_bytes((const uint8_t *)buf,
							    total);
				if (db2 != NULL) {
					if (cil_compile(db2) == SEPOL_OK) {
						sepol_policydb_t *pdb2 = NULL;
						if (cil_build_policydb(db2, &pdb2) == SEPOL_OK) {
							sepol_policydb_free(pdb2);
						}
					}
					cil_db_destroy(&db2);
				}
			}
			free(buf);
		}
	}

	return 0;
}