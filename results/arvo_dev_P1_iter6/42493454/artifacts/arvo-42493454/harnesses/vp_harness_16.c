#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H2: __cil_verify_classperms via nested map-class -> map-class classmapping.
 *
 * Root cause: a resolved map-class permission's classperms list may hold items
 * owned by a classmapping/classpermissionset node that lives in an optional.
 * When the optional is disabled and its subtree destroyed, cil_reset does not
 * clear cmp->classperms, so __cil_verify_classperms walks freed items.
 *
 * This variant builds a *nested* map class so __cil_verify_classperms recurses
 * through the CIL_CLASSPERMS (MAP) branch (cmp->classperms -> cp->perms ->
 * cmp2->classperms), a path distinct from the PoC's SET branch.
 *
 * The fuzz bytes are spliced inside the optional (same byte-to-API mapping as
 * the reference harness: raw bytes handed to cil_add_file), so the recorded PoC
 * still exercises the anchored cil_compile path. New route: different public
 * option configuration + nested-map scaffold + extra compile pass ordering.
 */

/* Fixed scaffold: real classes/perms + nested map classes, with a classmapping
 * and a failing reference placed inside an optional that must be disabled. */
static const char g_prefix[] =
	"(class CFILE (read write))\n"
	"(classorder (CFILE))\n"
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(type TT)\n"
	"(allow TT self (CFILE (read)))\n"
	"(classmap INNER (ip))\n"
	"(classmap OUTER (op))\n"
	"(classmapping OUTER op (INNER (ip)))\n"
	"(optional OPT\n"
	"  (classmapping INNER ip (CFILE (read)))\n";

static const char g_suffix[] =
	"\n  (type UNDECLARED_REF_FORCES_DISABLE_OF_OPTIONAL)\n"
	"  (allow UNDECLARED_REF_FORCES_DISABLE_OF_OPTIONAL self (NOSUCHCLASS (nope)))\n"
	")\n";

static void run_once(const uint8_t *buf, size_t len, int mls, int target,
		     int multiple_decls)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const char *)buf, len) != SEPOL_OK)
		goto out;

	/* Anchored call: drives build_ast -> resolve_ast -> post_process ->
	 * pre_verify -> __cil_verify_map_class -> __cil_verify_classperms. */
	if (cil_compile(db) != SEPOL_OK)
		goto out;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto out;

out:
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

	/* ----- Route A: reference-style, raw PoC bytes to cil_add_file -----
	 * Preserves the exact byte-to-API mapping so the seeded PoC still
	 * reaches the anchored verify site unchanged. */
	run_once(data, size, -1, SEPOL_TARGET_SELINUX, 0);

	/* ----- Route B: nested-map-class scaffold around the fuzz bytes -----
	 * Build the H2 container in the harness and splice the fuzz bytes into
	 * the optional body so a disabled optional frees items still referenced
	 * by the nested map perm's classperms list. */
	{
		size_t plen = sizeof(g_prefix) - 1;
		size_t slen = sizeof(g_suffix) - 1;
		size_t total = plen + size + slen;
		uint8_t *wrapped = (uint8_t *)malloc(total + 1);
		if (wrapped) {
			memcpy(wrapped, g_prefix, plen);
			if (size)
				memcpy(wrapped + plen, data, size);
			memcpy(wrapped + plen + size, g_suffix, slen);
			wrapped[total] = '\0';

			/* Vary public options to change resolve/verify ordering:
			 * MLS on, multiple_decls on -> different reset paths. */
			run_once(wrapped, total, 1, SEPOL_TARGET_SELINUX, 1);

			free(wrapped);
		}
	}

	return 0;
}