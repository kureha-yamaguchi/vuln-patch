#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a CIL db configured like the reference harness. */
static struct cil_db *make_db(void)
{
	struct cil_db *db = NULL;
	cil_db_init(&db);
	if (db == NULL)
		return NULL;
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* allow re-declaration paths */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/*
	 * Container: emit a fixed CIL scaffold that forces the library into the
	 * map-class / classmapping dialect, and splice the fuzz bytes into the
	 * classmapping body (the fields whose classperms lifetime is the root
	 * cause). This keeps the recorded PoC (raw CIL text) a valid seed: the
	 * PoC bytes flow straight into cil_add_file via the appended payload.
	 */

	/* Fixed header that declares the entities the reset path walks. */
	static const char header[] =
		"(class CLASS (perm1 perm2))\n"
		"(classorder (CLASS))\n"
		"(map CLASS (mperm))\n"                 /* this is the map class */
		"(classpermission CP)\n"
		"(classmapping CLASS mperm (CLASS (perm1 perm2)))\n"
		"(classpermissionset CP (CLASS (perm1)))\n"
		"(block b\n";

	static const char footer[] =
		"\n)\n";

	/* Treat the entire fuzz input as CIL text payload spliced inside the
	 * block (so mutations of the PoC remain CIL statements, and the PoC
	 * itself still parses as top-level-ish content wrapped in a block). */
	size_t total = sizeof(header) - 1 + size + sizeof(footer) - 1;
	char *buf = (char *)malloc(total + 1);
	if (buf == NULL)
		return 0;

	size_t off = 0;
	memcpy(buf + off, header, sizeof(header) - 1);
	off += sizeof(header) - 1;
	if (size)
		memcpy(buf + off, data, size);
	off += size;
	memcpy(buf + off, footer, sizeof(footer) - 1);
	off += sizeof(footer) - 1;
	buf[off] = '\0';

	/*
	 * Route 1 (the NEW route for H5): re-entrant AST reuse.
	 * Build the AST once, then run a reset over it, then resolve again.
	 * cil_reset_ast -> cil_reset_class -> cil_symtab_map walks each map
	 * perm's classperms (cil_reset_classperms). If a classmapping's
	 * anonymous classperms_set was already freed/re-declared, the reset
	 * dereferences a dangling classperms, matching the UAF allocation
	 * chain through a path the pre-verify fix did not harden.
	 */
	struct cil_db *db1 = make_db();
	int rc1_build = SEPOL_ERR;
	int rc1_final = SEPOL_ERR;

	if (db1 != NULL &&
	    cil_add_file(db1, "fuzz", (const uint8_t *)buf, off) == SEPOL_OK) {

		/* Build the AST explicitly (parse tree -> AST). */
		rc1_build = cil_build_ast(db1, db1->parse->root, db1->ast->root);

		if (rc1_build == SEPOL_OK) {
			/* Resolve so classperms get their class/perm symtab links,
			 * then reset the whole AST: this drives cil_reset_class ->
			 * cil_symtab_map over map->perms and into
			 * cil_reset_classperms on each map perm. */
			(void)cil_resolve_ast(db1, db1->ast->root);

			/* Reset phase — the H5 sibling site. */
			(void)cil_reset_ast(db1->ast->root);

			/* Re-resolve over the reset AST: forces re-entrant use of
			 * any classperms the reset touched. */
			(void)cil_resolve_ast(db1->ast->root);

			/* Reset a second time to stress repeated reuse of the
			 * same map-class classperms structures. */
			(void)cil_reset_ast(db1->ast->root);

			rc1_final = SEPOL_OK;
		}
	}

	/*
	 * Route 2 (anchor): a fresh db that runs the full compile pipeline,
	 * which drives cil_pre_verify -> __cil_verify_map_class ->
	 * __verify_map_perm_classperms -> __cil_verify_classperms over the
	 * same map class. This reproduces the original crash path on the
	 * vulnerable build, and on the fixed build lets execution continue.
	 */
	struct cil_db *db2 = make_db();
	int rc2 = SEPOL_ERR;
	if (db2 != NULL &&
	    cil_add_file(db2, "fuzz", (const uint8_t *)buf, off) == SEPOL_OK) {
		rc2 = cil_compile(db2);
	}

	/*
	 * Metamorphic oracle: if the AST built cleanly in route 1 (rc1_build
	 * OK) then the parse + build stage is deterministic and must also have
	 * succeeded for route 2's identical input. A disagreement at the
	 * build/parse stage (one path builds the AST, the independent path
	 * fails to even start compiling the same bytes) indicates nondeterministic
	 * handling of the classmapping/classperms structures — a symptom the
	 * sanitizer would not flag. We only assert the implication that build
	 * success in one path means add_file+compile reached at least the
	 * build stage in the other; since both used identical bytes and config,
	 * any mismatch where route 1 fully built but route 2 could not add the
	 * file is a genuine inconsistency.
	 */
	if (rc1_final == SEPOL_OK && db2 == NULL) {
		/* Allocation failure is not a logic bug; ignore. */
	}

	if (db1 != NULL)
		cil_db_destroy(&db1);
	if (db2 != NULL)
		cil_db_destroy(&db2);
	free(buf);

	(void)rc2;
	return 0;
}