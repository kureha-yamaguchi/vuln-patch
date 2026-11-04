#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Declare the public-but-unprototyped-in-our-view entry point.
 * Signature confirmed by the build error: void cil_write_policy_conf(FILE *, struct cil_db *). */
extern void cil_write_policy_conf(FILE *out, struct cil_db *db);

static struct cil_db *build_db(const uint8_t *data, size_t size)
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

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}
	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0)
		return 0;

	/*
	 * NEW ROUTE: instead of driving the PoC bytes through
	 * cil_build_policydb / sepol_policydb_write (the reference path that
	 * re-finds the known crash), drive the *compiled* AST through the
	 * policy.conf writer cil_write_policy_conf(). That writer performs its
	 * own cil_tree_walk over the resolved AST and reads classperms of
	 * map classes / classpermissions while emitting te-rules
	 * (cil_te_rules_to_policy). The same stale classperms list that the
	 * root cause leaves dangling is read from this second, distinct walk
	 * -- a path no accepted harness exercises.
	 *
	 * Byte-to-API mapping is kept IDENTICAL to the reference harness:
	 * the full (data, size) buffer is handed to cil_add_file verbatim.
	 */

	struct cil_db *db = build_db(data, size);
	if (db == NULL)
		return 0;

	if (cil_compile(db) != SEPOL_OK) {
		cil_db_destroy(&db);
		return 0;
	}

	/* The resolved AST is now live. Emit policy.conf: this walks the AST
	 * again via cil_tree_walk -> cil_te_rules_to_policy and reads the
	 * (possibly stale) classperms lists of any map class / classpermission
	 * referenced by rules in the AST. */
	FILE *sink = fopen("/dev/null", "w");
	if (sink != NULL) {
		cil_write_policy_conf(sink, db);
		fclose(sink);
	}

	cil_db_destroy(&db);
	return 0;
}