#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a db configured exactly like the reference harness. */
static struct cil_db *make_db(void)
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
	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	/*
	 * ANCHOR PATH.
	 * Keep the reference harness's byte-to-API mapping EXACTLY so the
	 * recorded PoC still reaches __cil_verify_classperms through the
	 * original (classmap/classmapping-in-optional) route:
	 *   cil_add_file(db, "fuzz", data, size) -> cil_compile(db)
	 */
	{
		struct cil_db *db = make_db();
		if (cil_add_file(db, "fuzz", data, size) == SEPOL_OK) {
			/* cil_compile -> cil_resolve_ast -> reset -> cil_post_process
			 * -> cil_pre_verify -> __cil_verify_map_class -> ... */
			cil_compile(db);
		}
		cil_db_destroy(&db);
	}

	/*
	 * NEW ROUTE: H5 — cil_copy_classperms.
	 *
	 * Drive the SAME fuzz bytes through the blockinherit/macro copy path so
	 * that cil_copy_classperms() creates fresh classperms structs for a
	 * classmapping that lives inside an inherited block, while the map perm
	 * lives outside it; the inheritance is wrapped in an optional that is
	 * forced to fail (reference to an undeclared type), so the copied subtree
	 * is reset/destroyed while the map perm still borrows its classperms.
	 *
	 * We emit the fixed prelude + scaffold bytes ourselves (so the fuzzer
	 * starts inside the right dialect) and splice the fuzz bytes into the
	 * body of the optional, where mutation can vary which statements survive
	 * resolution and how many resolve/reset passes run.
	 */
	{
		static const char prelude[] =
			"(sid SID)\n"
			"(sidorder (SID))\n"
			"(class file (read write))\n"
			"(classorder (file))\n"
			"(type security_t)\n"
			"(type unlabeled_t)\n"
			"(type bad_t)\n"
			"(roletype object_r security_t)\n"
			"(user system_u)\n"
			"(role object_r)\n"
			"(userrole system_u object_r)\n"
			"(category c0)\n"
			"(categoryorder (c0))\n"
			"(sensitivity s0)\n"
			"(sensitivityorder (s0))\n"
			"(sensitivitycategory s0 (c0))\n"
			"(level sysl (s0))\n"
			"(levelrange sysr (sysl) (sysl))\n"
			"(context sysc (system_u object_r security_t sysl))\n"
			"(sidcontext SID sysc)\n"
			/* map class declared OUTSIDE any optional/block */
			"(classmap CM (p))\n"
			/* block with a classmapping that references the map perm */
			"(block B\n"
			"  (classpermission cp)\n"
			"  (classpermissionset cp (file (read)))\n"
			"  (classmapping CM p (cp))\n"
			")\n"
			/* optional forced to fail: it inherits the block AND references\n"
			 * an undeclared type, so the whole optional is disabled, its copy\n"
			 * reset, and the borrowed classperms freed */
			"(optional o\n"
			"  (blockinherit B)\n"
			"  (allow undeclared_type_xyz self (file (read)))\n";

		static const char suffix[] =
			"\n)\n";

		size_t total = (sizeof(prelude) - 1) + size + (sizeof(suffix) - 1);
		char *buf = (char *)malloc(total + 1);
		if (buf) {
			size_t off = 0;
			memcpy(buf + off, prelude, sizeof(prelude) - 1);
			off += sizeof(prelude) - 1;
			if (size) {
				memcpy(buf + off, data, size);
				off += size;
			}
			memcpy(buf + off, suffix, sizeof(suffix) - 1);
			off += sizeof(suffix) - 1;
			buf[off] = '\0';

			struct cil_db *db2 = make_db();
			if (cil_add_file(db2, "fuzz_scaffold", (const uint8_t *)buf, off) == SEPOL_OK) {
				/* Full compile drives the blockinherit copy
				 * (cil_resolve_ast -> cil_copy_ast -> cil_copy_classperms),
				 * then reset of the disabled optional, then the pre-verify
				 * walk over the map class. */
				if (cil_compile(db2) == SEPOL_OK) {
					/* New route for the OUTPUT side too: emit the CIL policy
					 * conf for the successfully compiled db, exercising a path
					 * the main anchor does not take. */
					FILE *dev_null = fopen("/dev/null", "w");
					if (dev_null) {
						cil_write_policy_conf(dev_null, db2);
						fclose(dev_null);
					}
				}
			}
			cil_db_destroy(&db2);
			free(buf);
		}
	}

	return 0;
}