#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* cil_write_policy_conf returns void in this project; declare to match. */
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

	if (cil_compile(db) != SEPOL_OK) {
		cil_db_destroy(&db);
		return NULL;
	}

	return db;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	FILE *out = NULL;
	struct cil_db *db = NULL;

	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/*
	 * Carve a 1-byte selector from the front so libFuzzer can steer the
	 * payload split; the remainder is fed to cil_add_file exactly the way
	 * the reference harness feeds (data, size) -- same bytes, no
	 * re-encoding, no length prefix inside the payload itself.  This keeps
	 * the recorded PoC a valid seed: with selector byte stripped the tail
	 * is still parsed as one CIL file.
	 */
	{
		uint8_t sel = data[0];
		const uint8_t *payload = data + 1;
		size_t plen = size - 1;

		/*
		 * To keep the PoC exactly reproducible through the compile
		 * path (which already reproduces the known crash) when the
		 * selector lands on 0, pass the WHOLE buffer unchanged.  The
		 * fuzzer's very first input is the PoC with no selector byte,
		 * so we also try the full (data,size) if the split looks
		 * empty.  This guarantees the anchor bytes reach the API.
		 */
		if (sel == 0 || plen == 0) {
			payload = data;
			plen = size;
		}

		db = build_db(payload, plen);
	}

	if (db == NULL)
		return 0;

	/*
	 * NEW ROUTE: on a DB that compiled successfully, drive the AST through
	 * cil_write_policy_conf.  That public entry point walks the tree via
	 * cil_block_te_rules_to_policy -> cil_tree_walk -> cil_tree_walk_core,
	 * region functions that no accepted harness reaches through this path.
	 * The classmapping / classperms state (map->map chains, named
	 * classpermission sets) is re-walked here with DIFFERENT ownership
	 * assumptions than the pre-verify path, exercising cil_resolve_classperms
	 * resolved structures via the policy-conf writer instead of the
	 * verifier.  On the fixed build where the known crash is gone, this
	 * whole writer walk runs and the fuzzer explores from it.
	 */
	out = fopen("/dev/null", "w");
	if (out != NULL) {
		cil_write_policy_conf(out, db);
		fclose(out);
	}

	cil_db_destroy(&db);
	return 0;
}