#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* H2: nested map-class -> map-class classmapping, with the inner classmapping
 * placed inside a failing optional so its classperms list is freed while the
 * outer map perm still references it, and __cil_verify_classperms recurses
 * through cmp->classperms -> cp->perms -> cmp2->classperms after free.
 *
 * Primary route: exact reference byte-to-API mapping -- pass (data,size) to
 * cil_add_file / cil_compile unchanged, so the recorded PoC still triggers.
 *
 * New route: build a SECOND db from a scaffolded wrapper around the same bytes
 * and drive it through cil_write_policy_conf (a public entry point no accepted
 * harness calls) -- cil_tree_walk -> cil_te_rules_to_policy path into the
 * region, reached before the anchored compile. */

extern int cil_write_policy_conf(FILE *out, struct cil_db *db);

static void set_opts(struct cil_db *db)
{
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);
}

/* Fixed scaffold that sets up nested map classes outside an optional, plus a
 * failing optional whose body (owned by the optional subtree) contributes the
 * dangling classmapping items. The fuzzer owns the tail payload spliced in. */
static const char scaffold_head[] =
	"(class file (read write))\n"
	"(classorder (file))\n"
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(type t)\n"
	"(classmap m2 (b))\n"
	"(classmap m1 (a))\n"
	"(classmapping m1 a (m2 (b)))\n"
	"(optional o\n"
	"  (classmapping m2 b (file (read)))\n";

static const char scaffold_tail[] =
	"  (type undeclared_ref_xyz)\n"
	"  (allow undeclared_ref_xyz self (file (read)))\n"
	")\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	/* ---- NEW ROUTE: scaffolded db, nested map-class H2 variant ---- */
	/* Splice the fuzz bytes into the optional body so the fuzzer can vary
	 * which mappings / undeclared refs sit inside the failing optional. */
	{
		size_t n = sizeof(scaffold_head) - 1 + size +
			   sizeof(scaffold_tail) - 1;
		char *buf = (char *)malloc(n + 1);
		if (buf) {
			size_t off = 0;
			memcpy(buf + off, scaffold_head, sizeof(scaffold_head) - 1);
			off += sizeof(scaffold_head) - 1;
			if (size) {
				memcpy(buf + off, data, size);
				off += size;
			}
			memcpy(buf + off, scaffold_tail, sizeof(scaffold_tail) - 1);
			off += sizeof(scaffold_tail) - 1;
			buf[off] = '\0';

			struct cil_db *sdb = NULL;
			cil_db_init(&sdb);
			set_opts(sdb);
			if (cil_add_file(sdb, "fuzz_scaffold",
					 (const uint8_t *)buf, off) == SEPOL_OK) {
				if (cil_compile(sdb) == SEPOL_OK) {
					/* Drive the resolved AST through the
					 * policy.conf writer -- a public entry
					 * point into cil_tree_walk / region that
					 * no accepted harness exercises. */
					FILE *dn = fopen("/dev/null", "w");
					if (dn) {
						cil_write_policy_conf(dn, sdb);
						fclose(dn);
					}
				}
			}
			cil_db_destroy(&sdb);
			free(buf);
		}
	}

	/* ---- ANCHOR: exact reference byte-to-API mapping for the PoC ---- */
	{
		struct cil_db *db = NULL;
		sepol_policydb_t *pdb = NULL;
		struct sepol_policy_file *pf = NULL;
		FILE *dev_null = NULL;

		cil_db_init(&db);
		set_opts(db);

		if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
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
		sepol_policydb_write(pdb, pf);

exit:
		if (dev_null != NULL)
			fclose(dev_null);
		cil_db_destroy(&db);
		sepol_policydb_free(pdb);
		sepol_policy_file_free(pf);
	}

	return 0;
}