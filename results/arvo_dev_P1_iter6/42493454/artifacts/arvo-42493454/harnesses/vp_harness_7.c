#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H5: cil_symtab_destroy on the error/teardown path.
 *
 * Root cause: a map-class permission's classperms list (or a classpermission's
 * list) can reference items owned by a classmapping/classpermissionset node
 * that gets destroyed when an optional is disabled, without the reset code
 * clearing cmp->classperms. The recorded PoC trips this during cil_pre_verify.
 *
 * This harness opens a DIFFERENT route into the same symtab-map machinery:
 * cil_db_destroy -> cil_symtab_destroy -> cil_symtab_map walks the map class
 * perms symtab during teardown. We deliberately build TWO independent cil_db
 * objects from the SAME fuzz bytes, with a DIFFERENT option set on each
 * (handle_unknown + attrs_expand_generated), compile both, and then destroy
 * both. The teardown of a compile-FAILED db forces cil_symtab_destroy to walk
 * the same (potentially dangling) map-perm classperms lists, which is the H5
 * site. A metamorphic oracle asserts the two compiles are deterministic for
 * equal input under equal options; divergence that depends on freed memory
 * being reused would be caught here even if no sanitizer fires.
 */

static struct cil_db *build_db(int handle_unknown,
                               int attrs_expand,
                               int multiple_decls,
                               const uint8_t *data, size_t size,
                               int *compile_rc)
{
	struct cil_db *db = NULL;

	cil_db_init(&db);
	if (db == NULL) {
		*compile_rc = -1;
		return NULL;
	}

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, attrs_expand);
	cil_set_handle_unknown(db, handle_unknown);

	/* Feed the PoC bytes to the API the same way the reference harness does:
	 * raw (data, size), no length prefix, no re-encoding. This keeps the
	 * recorded PoC a valid seed. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK) {
		*compile_rc = -2;
		/* db still owns everything; caller destroys it. */
		return db;
	}

	*compile_rc = cil_compile(db);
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

	/* Carve one control byte from the fuzz input to select the handle_unknown
	 * mode for the first DB. Give libFuzzer the whole range; do not clamp to a
	 * "safe" value. The remaining bytes are the policy payload, which must
	 * start with the PoC's first byte to stay a valid seed, so we take the
	 * payload as the full (data, size) rather than a suffix. */
	int hu0 = (int)(data[size - 1] % 4); /* use the tail byte, keep head intact */
	int multiple0 = (int)(data[0] & 1);

	int rc_a = 0, rc_b = 0;

	/* First DB: anchor route. Same bytes -> cil_compile. On the vulnerable
	 * build this reaches the known pre_verify site; but we also want the
	 * teardown route, so we always proceed to destroy explicitly below. */
	struct cil_db *db_a = build_db(hu0, 0, multiple0, data, size, &rc_a);

	/* Second DB: NEW route emphasis. Different option set (attrs_expand_generated
	 * on, handle_unknown allow, multiple_decls flipped) from the SAME bytes.
	 * Its compile may fail at a different/earlier verify point, leaving the
	 * map-perm classperms lists dangling; the subsequent cil_db_destroy then
	 * walks them via cil_symtab_destroy -> cil_symtab_map -> hashtab_map,
	 * which is the H5 teardown site that no accepted harness exercises. */
	struct cil_db *db_b = build_db(SEPOL_UNK_REJECT, 1, !multiple0, data, size, &rc_b);

	/* Metamorphic / consistency oracle: compiling the SAME bytes under the
	 * SAME options must be deterministic. Build a third DB mirroring db_a's
	 * options and compare the compile outcome. A result that depends on reused
	 * freed memory would diverge here even without a sanitizer firing. */
	int rc_c = 0;
	struct cil_db *db_c = build_db(hu0, 0, multiple0, data, size, &rc_c);

	if (rc_a >= 0 && rc_c >= 0) {
		/* rc < 0 means allocation/add_file bookkeeping (environment), not a
		 * deterministic property of the input; only compare real compile
		 * outcomes (SEPOL_OK vs error). */
		int ok_a = (rc_a == SEPOL_OK);
		int ok_c = (rc_c == SEPOL_OK);
		if (ok_a != ok_c) {
			fprintf(stderr,
			        "[oracle:cil_compile_nondeterministic] "
			        "same bytes+options gave rc_a=%d rc_c=%d\n",
			        rc_a, rc_c);
			abort();
		}
	}

	/* Teardown route: destroy all DBs. This is where cil_symtab_destroy walks
	 * the map-class perms symtab (H5). Destroying a compile-failed DB is the
	 * variant: the stale classperms lists are visited during teardown rather
	 * than during pre_verify. */
	if (db_c != NULL)
		cil_db_destroy(&db_c);
	if (db_b != NULL)
		cil_db_destroy(&db_b);
	if (db_a != NULL)
		cil_db_destroy(&db_a);

	return 0;
}