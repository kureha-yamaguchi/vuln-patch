#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a cil_db from a byte buffer exactly the way the reference harness
 * maps bytes -> API (cil_add_file(db,"fuzz",data,size) then cil_compile). */
static int run_compile(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	int rc = SEPOL_ERR;
	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1;
	}

	rc = cil_compile(db);
	/* db still owns everything; just destroy it. */
	cil_db_destroy(&db);
	return rc;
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

	/* ---- ROUTE 1: anchor exactly as the reference harness ----
	 * Feed the raw PoC bytes straight through cil_add_file + cil_compile.
	 * This preserves the byte-to-API mapping so the recorded PoC still
	 * reaches cil_pre_verify -> __cil_verify_map_class -> __cil_verify_classperms. */
	int rc_plain = run_compile(data, size);

	/* ---- ROUTE 2 (H4): classmapping-teardown dialect ----
	 * Prepend a fixed scaffold that puts the parser inside the
	 * classmapping / map-class dialect, then splice the fuzz bytes after it.
	 * The scaffold declares the (sid SID)(sidorder(SID)) backbone plus a map
	 * class and a classmap statement so the fuzzer's mutations of the trailing
	 * bytes can introduce duplicate / erroneous (classmapping ...) statements
	 * for the same map perm.  That drives cil_destroy_classmapping (the free
	 * site) during build/resolve while a map perm still references the derived
	 * classperms, and cil_pre_verify later walks the stale link. */
	{
		static const char scaffold[] =
			"(sid SID)\n"
			"(sidorder (SID))\n"
			"(class CLASS (perm))\n"
			"(classorder (CLASS))\n"
			"(classmap CM (MP))\n";
		size_t slen = sizeof(scaffold) - 1;

		/* allocate scaffold + payload */
		uint8_t *buf = (uint8_t *)malloc(slen + size);
		if (buf) {
			memcpy(buf, scaffold, slen);
			memcpy(buf + slen, data, size);
			/* Real work driven through the new route before (and in addition
			 * to) the anchored reproduction above. */
			int rc_scaf = run_compile(buf, slen + size);
			(void)rc_scaf;
			free(buf);
		}
	}

	/* ---- ORACLE: determinism of compilation over the raw PoC bytes ----
	 * Compiling the same input twice (independent cil_db instances) must yield
	 * the same success/failure outcome for any correct implementation.  A fix
	 * that only reorders teardown but leaves aliased/dangling classperms could
	 * make the second run diverge (e.g. succeed vs. fail) depending on heap
	 * state or freed-but-reused memory.  Report such a disagreement. */
	{
		int rc_again = run_compile(data, size);
		/* Normalise: we only care whether each run reported overall SEPOL_OK.
		 * rc_plain == -1 means the file was rejected at add_file; keep that
		 * distinct but stable. */
		int ok1 = (rc_plain == SEPOL_OK);
		int ok2 = (rc_again == SEPOL_OK);
		int add_fail1 = (rc_plain == -1);
		int add_fail2 = (rc_again == -1);

		if (ok1 != ok2 || add_fail1 != add_fail2) {
			fprintf(stderr,
				"[oracle:cil_compile_determinism] identical input produced "
				"different compile outcomes: run1 rc=%d run2 rc=%d\n",
				rc_plain, rc_again);
			abort();
		}
	}

	return 0;
}