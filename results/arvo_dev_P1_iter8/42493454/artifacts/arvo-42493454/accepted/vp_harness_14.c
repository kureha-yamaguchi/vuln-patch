#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H7 harness: drive __cil_verify_classperms through the SET branch recursion
 * (map class -> named classpermission -> map perm), where a named
 * classpermission's classperms list can hold a dangling pointer after a
 * reset/destroy of a classpermissionset that lived inside a disabled optional.
 *
 * The anchor keeps the reference harness's byte-to-API mapping EXACTLY:
 * the recorded PoC bytes are passed to cil_add_file(db, "fuzz", data, size)
 * and cil_compile(db) in the same way. The new route is a SECOND, independent
 * compile of a harness-built container that splices the fuzz bytes into the
 * H7 scaffold fields, so that on the fixed build the fuzzer explores the
 * mixed map-class / named-classpermission chain across two optionals.
 */

static void run_cil_compile(const uint8_t *buf, size_t len)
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
		goto out;

	if (cil_compile(db) != SEPOL_OK)
		goto out;

	/* Keep post-compile stages so the full region runs on the fixed build. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto out;

out:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	/* ---- ANCHOR: feed the PoC bytes exactly like the reference harness ---- */
	run_cil_compile(data, size);

	/* ---- EXPLORE (H7): build the mixed map-class / classpermission chain
	 *      container in the harness and splice fuzz bytes into the fields that
	 *      matter (permission names, optional/unresolvable references), then
	 *      compile it as a separate pass. This gives the fuzzer a start inside
	 *      the H7 dialect: map perm -> named classpermission -> map perm.      */
	if (size >= 1) {
		/*
		 * Carve two short identifier fragments from the fuzz input. We give
		 * libFuzzer the full byte range for these fields (no clamping to
		 * "safe" values) by only sanitizing bytes to CIL-identifier-legal
		 * characters so the parser reaches resolve/verify rather than dying
		 * at the lexer.
		 */
		char permname[16];
		char refname[16];
		size_t i;
		size_t n0 = size < 6 ? size : 6;
		size_t n1 = (size > 6) ? ((size - 6 < 6) ? (size - 6) : 6) : 0;

		/* permission fragment */
		for (i = 0; i < n0; i++) {
			uint8_t c = data[i];
			if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			    (c >= '0' && c <= '9') || c == '_')
				permname[i] = (char)c;
			else
				permname[i] = 'p';
		}
		if (n0 == 0)
			permname[n0++] = 'p';
		permname[n0] = '\0';

		/* reference-name fragment (drives the unresolvable reference target) */
		for (i = 0; i < n1; i++) {
			uint8_t c = data[6 + i];
			if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			    (c >= '0' && c <= '9') || c == '_')
				refname[i] = (char)c;
			else
				refname[i] = 'z';
		}
		if (n1 == 0)
			refname[n1++] = 'z';
		refname[n1] = '\0';

		{
			/* Fixed H7 scaffold with spliced fields. */
			char head[1024];
			int hlen = snprintf(head, sizeof(head),
				"(sid SID)\n"
				"(sidorder (SID))\n"
				"(class C (%s))\n"
				"(classorder (C))\n"
				"(classmap CM (%s))\n"
				"(classpermission CP)\n"
				"(classmapping CM %s CP)\n"
				"(classmapping CM %s (C (%s)))\n"
				"(optional o1\n"
				"  (classpermissionset CP ((CM (%s))))\n"
				"  (type %s)\n"
				"  (allow %s self (C (%s)))\n"
				")\n"
				"(optional o2\n"
				"  (classmapping CM %s CP)\n"
				"  (typeattributeset %s (%s))\n"
				")\n",
				permname,       /* class C perm */
				permname,       /* classmap CM perm */
				permname,       /* classmapping CM perm -> CP */
				permname,       /* classmapping CM perm -> (C (perm)) */
				permname,       /* perm inside (C (perm)) */
				permname,       /* classpermissionset perm (CM (perm)) */
				refname,        /* type in optional (benign) */
				refname,        /* allow source type (undeclared -> disables o1) */
				permname,       /* allow perm */
				permname,       /* o2 classmapping CM perm -> CP */
				refname,        /* typeattributeset attr (undeclared -> disables o2) */
				refname);       /* typeattributeset member (undeclared) */

			if (hlen > 0 && (size_t)hlen < sizeof(head)) {
				/*
				 * Append the raw fuzz tail after the scaffold so mutations of
				 * the PoC body flow into the same compile (extra statements,
				 * extra optionals, etc.). No length prefix, no re-encoding.
				 */
				size_t total = (size_t)hlen + size + 1;
				uint8_t *buf = (uint8_t *)malloc(total);
				if (buf) {
					memcpy(buf, head, (size_t)hlen);
					buf[hlen] = '\n';
					if (size > 1)
						memcpy(buf + hlen + 1, data, size - 1);
					run_cil_compile(buf, (size_t)hlen + 1 + (size > 1 ? size - 1 : 0));
					free(buf);
				}
			}
		}
	}

	return 0;
}