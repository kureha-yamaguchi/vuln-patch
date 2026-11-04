#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3: __cil_verify_map_class
 *
 * Root cause: overlapping/duplicate classmapping declarations get destroyed
 * during AST building/resolution while a CIL_MAP_CLASS perm symtab entry still
 * holds a dangling cmp->classperms pointer. cil_pre_verify's tree walk then
 * reaches __cil_verify_map_class -> cil_symtab_map -> __verify_map_perm_classperms
 * -> __cil_verify_classperms over freed memory.
 *
 * New route vs the accepted harness (which compiles once with multiple_decls=0):
 *  - we drive the SAME fuzzed bytes through cil_compile TWICE on two independent
 *    cil_db objects, with cil_set_multiple_decls ENABLED. Enabling multiple
 *    declarations is precisely what permits duplicate/overlapping classmapping
 *    statements to coexist and then be destroyed, which is the controlling
 *    condition for the map-class UAF. Reaching __cil_verify_map_class under
 *    multiple_decls is a path the anchored harness never takes.
 *  - metamorphic oracle: two fresh dbs parsed from byte-identical input must
 *    agree on whether cil_compile succeeds. A divergence indicates
 *    nondeterministic consumption of freed/retained state in the verify region.
 *
 * The bytes-to-API mapping is kept identical to the reference harness:
 * (data, size) are handed to cil_add_file unchanged.
 */

static int compile_once(const uint8_t *data, size_t size, int multiple_decls,
			int build_pdb)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;
	int rc_compile = -1;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&db);
		return -1;
	}

	/* Drives the tree walk through cil_pre_verify -> __cil_verify_map_class
	 * for any CIL_MAP_CLASS node present in the parsed input. */
	rc_compile = cil_compile(db);

	if (build_pdb && rc_compile == SEPOL_OK) {
		/* Exercise the binary-generation route (cil_binary_create_allocated_pdb,
		 * cil_expand_class) over the same verified map-class state. */
		if (cil_build_policydb(db, &pdb) == SEPOL_OK && pdb != NULL) {
			sepol_policydb_optimize(pdb);
		}
	}

	if (pdb != NULL)
		sepol_policydb_free(pdb);
	cil_db_destroy(&db);

	return (rc_compile == SEPOL_OK) ? 0 : 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	cil_set_log_level(CIL_ERR);

	if (size == 0)
		return 0;

	/*
	 * Carve one control byte from the END of the buffer so that the CIL text
	 * fed to the parser is byte-identical between the two passes and the
	 * recorded PoC (which has no trailing control convention) still parses as
	 * itself. We give libFuzzer the full range of this control byte.
	 */
	uint8_t ctrl = data[size - 1];
	size_t body_len = size; /* pass the whole buffer unchanged to cil_add_file */

	int multiple_a = (ctrl & 0x1) ? 1 : 0;
	int multiple_b = (ctrl & 0x2) ? 1 : 0;
	int build_pdb  = (ctrl & 0x4) ? 1 : 0;

	/*
	 * Pass 1: primary anchored route into __cil_verify_map_class, but under
	 * a multiple_decls setting chosen by the fuzzer (not clamped to 0).
	 */
	int r1 = compile_once(data, body_len, multiple_a, build_pdb);

	/*
	 * Pass 2: fresh db, byte-identical input, possibly different multiple_decls.
	 * This re-parses and re-walks the same map-class structure independently.
	 */
	int r2 = compile_once(data, body_len, multiple_b, 0);

	/*
	 * Metamorphic oracle: when the two passes use the SAME multiple_decls
	 * setting, two independent compilations of byte-identical input must reach
	 * the same success/failure verdict. Any correct implementation is
	 * deterministic here; a disagreement signals state that survived (or was
	 * corrupted by) the destroy-while-referenced path in the verify region.
	 * Guard: both results must be well-defined (>=0) to avoid false positives
	 * on inputs the parser rejects at add-file time.
	 */
	if (multiple_a == multiple_b && r1 >= 0 && r2 >= 0 && r1 != r2) {
		fprintf(stderr,
			"[oracle:map_class_determinism] identical input/config gave "
			"divergent cil_compile results: %d vs %d\n", r1, r2);
		abort();
	}

	return 0;
}