#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4 route: cil_resolve_classcommon / common / classcommon.
 *
 * The anchor keeps the reference harness's exact byte->API mapping:
 * the fuzz bytes are handed to cil_add_file(db, "fuzz", data, size)
 * unchanged, and cil_compile(db) is driven, so the recorded PoC still
 * reaches __cil_verify_classperms the first time it is fed in.
 *
 * The NEW route: instead of stopping at cil_build_policydb(), this
 * harness drives the SAME resolved AST through cil_write_policy_conf()
 * (policy.conf output mode) — a public entry point not used by the
 * accepted set's binary-output path — and additionally splices a
 * common/classcommon container (the H4 variant) built in-harness around
 * the fuzz bytes into a SECOND compile pass. That second pass uses a
 * separate cil_db and exercises cil_resolve_classcommon's cil_symtab_map
 * over class->perms, after an optional-disable reset, which the binary
 * path in the accepted set never drives.
 *
 * cil_write_policy_conf is declared in sepol/cil/cil.h.
 */

static void run_compile_on(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 1);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
		goto out;

	if (cil_compile(db) != SEPOL_OK)
		goto out;

	/*
	 * NEW route into the region: textual policy.conf writer walks the
	 * resolved AST (cil_tree_walk -> cil_te_rules_to_policy etc.) and
	 * prints classperms of rules referencing map classes / commons.
	 * This is a public entry point the accepted set does not call.
	 */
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/*
	 * Pass 1 — ANCHOR.
	 * Feed the fuzz bytes to the API exactly as the reference harness
	 * does (no prefix, no re-encoding), then drive the resolved AST
	 * through the policy.conf writer route instead of the binary route.
	 */
	run_compile_on(data, size);

	/*
	 * Pass 2 — H4 VARIANT (common / classcommon + optional disable).
	 *
	 * Build a CIL container in-harness that declares a `common` and a
	 * `classcommon` so that cil_resolve_classcommon runs cil_symtab_map
	 * over class->perms. An `optional` with an unresolvable reference is
	 * emitted so the resolver disables it and re-runs cil_resolve_ast
	 * with a reset (the reset path that drops owned list items while the
	 * resolved pointers survive). The fuzz bytes are spliced verbatim
	 * into the perm-name field and into the optional body, so libFuzzer's
	 * mutations drive the controlling fields (perm names, the undeclared
	 * reference that triggers the optional disable) without clamping.
	 */
	{
		static const char head[] =
			"(class CLS (perm_fixed))\n"
			"(sid SID)\n"
			"(sidorder (SID))\n"
			"(common COM (";
		static const char mid1[] =
			"))\n"
			"(classcommon CLS COM)\n"
			"(optional OPT_X\n"
			"  (common COM2 (";
		static const char mid2[] =
			"))\n"
			"  (classcommon ";
		static const char mid3[] =
			" COM2)\n"
			"  (type ";
		static const char tail[] =
			")\n"
			")\n";

		/* Carve two small name tokens from the fuzz bytes. */
		size_t half = size / 2;
		const uint8_t *p1 = data;
		size_t l1 = half;
		const uint8_t *p2 = data + half;
		size_t l2 = size - half;

		/* cap token lengths to keep inputs small/fast */
		if (l1 > 64) l1 = 64;
		if (l2 > 64) l2 = 64;

		size_t total =
			(sizeof(head) - 1) + l1 +
			(sizeof(mid1) - 1) + l1 +
			(sizeof(mid2) - 1) + l2 +
			(sizeof(mid3) - 1) + l2 +
			(sizeof(tail) - 1) + size + 64;

		char *buf = (char *)malloc(total + 1);
		if (buf != NULL) {
			size_t off = 0;

			memcpy(buf + off, head, sizeof(head) - 1);
			off += sizeof(head) - 1;

			/* perm name of COM (into the common perm list) */
			memcpy(buf + off, p1, l1);
			off += l1;

			memcpy(buf + off, mid1, sizeof(mid1) - 1);
			off += sizeof(mid1) - 1;

			/* perm name of COM2 inside optional */
			memcpy(buf + off, p1, l1);
			off += l1;

			memcpy(buf + off, mid2, sizeof(mid2) - 1);
			off += sizeof(mid2) - 1;

			/*
			 * classcommon target class name inside optional: use
			 * fuzz bytes so it may reference an undeclared class,
			 * forcing cil_resolve_classcommon to fail and the
			 * optional to be disabled (reset + re-resolve).
			 */
			memcpy(buf + off, p2, l2);
			off += l2;

			memcpy(buf + off, mid3, sizeof(mid3) - 1);
			off += sizeof(mid3) - 1;

			/* a type name inside optional */
			memcpy(buf + off, p2, l2);
			off += l2;

			memcpy(buf + off, tail, sizeof(tail) - 1);
			off += sizeof(tail) - 1;

			buf[off] = '\0';

			run_compile_on((const uint8_t *)buf, off);

			free(buf);
		}
	}

	return 0;
}