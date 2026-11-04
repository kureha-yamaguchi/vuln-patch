#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H8: cil_fill_classperms
 *
 * Root cause under test: the lifetime assumption on a map/classperms's
 * classperms list. H8 drives the CONSTRUCTION side: malformed
 * (classpermissionset ...) / classmapping class-permission lists so that
 * cil_fill_classperms takes its cleanup branch (*cp = NULL, destroy) while a
 * reference may persist, then lets the later verify walk (__cil_verify_classperms
 * via cil_pre_verify) dereference whatever survived.
 *
 * New route vs. accepted set: we build the dialect container in the harness
 * (fixed classpermissionset/classmapping scaffold) and splice the fuzz bytes
 * directly into the class-permission list fields, and we run a second compile
 * of the identical source to assert an idempotence oracle on compile outcome.
 */

static int do_compile(const uint8_t *src, size_t len)
{
	struct cil_db *db = NULL;
	int rc;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);           /* allow re-declaration paths */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (char *)src, len) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1;
	}

	rc = cil_compile(db);  /* build_ast -> resolve -> fqn -> post(pre_verify) */

	cil_db_destroy(&db);
	return rc == SEPOL_OK ? 0 : 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/*
	 * Build the H8 container in-harness. The fuzzer owns the bytes that go
	 * into the class / permission-list fields of a classpermissionset and a
	 * classmapping, which is exactly where cil_fill_classperms reads
	 * parse_current->data and parse_current->next and may reach its cleanup
	 * branch on malformed/truncated lists.
	 *
	 * We copy the fuzz payload verbatim (same bytes-to-API mapping as the
	 * reference harness: raw buffer passed to cil_add_file) but ALSO emit a
	 * second, scaffolded variant that frames those bytes inside the
	 * classpermissionset/classmapping dialect so mutations land on the
	 * construction-side path directly.
	 */

	/* --- Variant A: raw payload (keeps the recorded PoC valid as a seed) --- */
	{
		/* cil_add_file does not require NUL termination (it takes len),
		 * but copy to be safe against any internal strlen assumptions. */
		uint8_t *raw = (uint8_t *)malloc(size + 1);
		if (raw) {
			memcpy(raw, data, size);
			raw[size] = '\0';
			(void)do_compile(raw, size);
			free(raw);
		}
	}

	/* --- Variant B: scaffolded classperms construction route --- */
	{
		static const char head[] =
			"(class c (p0 p1 p2))\n"
			"(classorder (c))\n";

		/*
		 * Splice the fuzz bytes into the class-permission list slots of a
		 * classpermissionset and a classmapping + map class. The fuzzer
		 * controls the class name token and the permission sublist, so it
		 * can produce truncated lists, empty perm sublists "( )", nested
		 * lists, or bad tokens -- the inputs that drive cil_fill_classperms
		 * into its cleanup branch.
		 */
		const char *mid1 = "\n(classpermissionset cps (";
		const char *mid2 = "))\n(classmap mc (mp))\n(classmapping mc mp (";
		const char *tail = "))\n";

		size_t cap = sizeof(head) - 1
			+ strlen(mid1) + size
			+ strlen(mid2) + size
			+ strlen(tail) + 1;

		char *buf = (char *)malloc(cap);
		if (buf) {
			size_t off = 0;
			memcpy(buf + off, head, sizeof(head) - 1);
			off += sizeof(head) - 1;

			memcpy(buf + off, mid1, strlen(mid1));
			off += strlen(mid1);
			memcpy(buf + off, data, size);
			off += size;

			memcpy(buf + off, mid2, strlen(mid2));
			off += strlen(mid2);
			memcpy(buf + off, data, size);
			off += size;

			memcpy(buf + off, tail, strlen(tail));
			off += strlen(tail);
			buf[off] = '\0';

			/*
			 * Idempotence oracle: compiling the exact same source bytes
			 * twice (independent cil_db instances) must yield the same
			 * accept/reject outcome. A fix that leaves a dangling classperms
			 * reference can make the second parse's state diverge or the
			 * outcome flip; any genuine disagreement is a real bug a crash
			 * sanitizer alone would miss.
			 */
			int r1 = do_compile((const uint8_t *)buf, off);
			int r2 = do_compile((const uint8_t *)buf, off);

			if (r1 >= 0 && r2 >= 0 && r1 != r2) {
				fprintf(stderr,
					"[oracle:classperms-compile-idempotence] "
					"same source gave outcome %d then %d\n",
					r1, r2);
				abort();
			}

			free(buf);
		}
	}

	return 0;
}