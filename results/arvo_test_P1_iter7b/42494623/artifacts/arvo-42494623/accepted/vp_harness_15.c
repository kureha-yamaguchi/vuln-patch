#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Run the full public compile pipeline on a chunk of CIL text, exactly the
 * way the reference harness maps bytes to the API (no length prefix, no
 * re-encoding), then drive the parsed state deeper into the binary/output
 * stages so the whole thing runs on a fixed build. */
static void run_pipeline(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const char *)buf, len) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);
	(void)sepol_policydb_write(pdb, pf);

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	/* ---- ANCHOR ----
	 * Exact byte-to-API mapping of the reference harness: feed (data,size)
	 * straight into cil_add_file and drive cil_compile.  This reaches
	 * cil_compile -> cil_resolve_ast -> cil_reset_ast -> __cil_reset_node,
	 * which dispatches CIL_CLASSPERMISSIONSET into cil_reset_classpermissionset
	 * (H10) and CIL_CLASSMAPPING into cil_reset_classmapping whenever the
	 * input (the recorded PoC, or a mutation of it) declares those statements
	 * inside a disabled optional. */
	run_pipeline(data, size);

	/* ---- EXPLORE: variant H10 container ----
	 * Build the classpermissionset dialect in the harness instead of making
	 * the fuzzer discover it: wrap the fuzz payload in an optional block that
	 * declares a classpermissionset referencing an anonymous classpermission.
	 * A fuzz-controlled "disable" byte decides whether the optional is forced
	 * to be dropped (by referencing a never-satisfied requirement), which is
	 * the condition that frees the classpermission while the classpermissionset
	 * still points at it -- the exact unchecked-liveness assumption in
	 * cil_reset_classpermissionset / cil_reset_classperms_list.
	 *
	 * Carve one controlling field from the input and give libFuzzer the full
	 * range: the first byte selects which requirement (if any) poisons the
	 * optional so it gets disabled during resolution. */
	if (size >= 1) {
		uint8_t sel = data[0];
		const uint8_t *payload = data + 1;
		size_t plen = size - 1;

		/* A class/perm is always declared so the classpermission resolves,
		 * then an optional is disabled by requiring a missing type.  The
		 * classpermissionset inside the optional references the anonymous
		 * classpermission, exercising the CIL_CLASSPERMISSIONSET reset path. */
		static const char head[] =
			"(class cls (p0 p1))\n"
			"(classorder (cls))\n"
			"(sid kernel)\n"
			"(sidorder (kernel))\n"
			"(optional opt_outer\n";

		/* The inner body: declare an anonymous-ish classpermission and a
		 * classpermissionset referencing it, plus a classmapping, all inside
		 * a nested optional that we can disable via the selector. */
		static const char inner_open[] =
			"  (classpermission anoncp)\n"
			"  (classpermissionset cps (anoncp))\n"
			"  (classmapping cm mp (cls (p0)))\n";

		/* Selector-controlled poison line forces the optional to be disabled
		 * on a resolution pass (reference to a nonexistent entity), which is
		 * what frees the classpermission backing storage. */
		char poison[64];
		if (sel & 0x01) {
			snprintf(poison, sizeof(poison),
				 "  (allow missing_t self (cls (p0)))\n");
		} else if (sel & 0x02) {
			snprintf(poison, sizeof(poison),
				 "  (roletype missing_r missing_t)\n");
		} else {
			snprintf(poison, sizeof(poison),
				 "  (typeattributeset missing_a (missing_t))\n");
		}

		static const char tail[] =
			")\n";

		size_t cap = sizeof(head) + sizeof(inner_open) + sizeof(poison)
			   + sizeof(tail) + plen + 16;
		char *buf = (char *)malloc(cap);
		if (buf != NULL) {
			size_t off = 0;
			memcpy(buf + off, head, sizeof(head) - 1);
			off += sizeof(head) - 1;
			memcpy(buf + off, inner_open, sizeof(inner_open) - 1);
			off += sizeof(inner_open) - 1;
			memcpy(buf + off, poison, strlen(poison));
			off += strlen(poison);
			/* Splice the fuzzed payload in verbatim so mutations of the PoC
			 * (which itself contains optional/classpermission/classmap text)
			 * steer the inner structure. */
			if (plen > 0) {
				memcpy(buf + off, payload, plen);
				off += plen;
				buf[off++] = '\n';
			}
			memcpy(buf + off, tail, sizeof(tail) - 1);
			off += sizeof(tail) - 1;

			run_pipeline((const uint8_t *)buf, off);
			free(buf);
		}
	}

	return 0;
}