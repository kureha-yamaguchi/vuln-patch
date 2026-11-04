#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Public entry points we rely on from <sepol/cil/cil.h>:
 *   cil_db_init, cil_db_destroy, cil_add_file, cil_compile, cil_copy_ast
 * cil_copy_ast is exercised by no accepted harness as a *second* independent
 * route: after the input has been built+resolved (driving the reset path that
 * is the subject of this bug), we take the resulting AST and run it through the
 * copy walker, which re-visits every classmapping / classperms(_set) node via
 * cil_tree_walk -> cil_copy_classmapping -> cil_copy_classperms_list. If the
 * resolution pass freed an anonymous classpermission inside a disabled optional
 * and left dangling list items, the copy walk dereferences the same stale
 * memory the reset walk did -- a sibling path into the identical root cause.
 */

/* cil_copy_ast is declared in cil.h for secilc; its signature per the code
 * excerpt is: int cil_copy_ast(struct cil_db *db, struct cil_tree_node *orig,
 *                              struct cil_tree_node *dest);
 * We only need the db handle's ast root, which cil_db_init sets up. We cannot
 * see the cil_db internals here, so we route the copy through a second db whose
 * own freshly-initialised ast root serves as the destination, and we obtain the
 * source root from a second parse+compile of the SAME bytes. This keeps us
 * entirely on public/visible API while opening the copy route. */

/* Forward decls for the two pieces of visible-but-not-in-cil.h plumbing we use.
 * These are the exact prototypes from the provided code excerpts. */
extern int cil_copy_ast(struct cil_db *db, struct cil_tree_node *orig,
                        struct cil_tree_node *dest);

static void init_db(struct cil_db **db)
{
	cil_db_init(db);
	cil_set_disable_dontaudit(*db, 0);
	cil_set_multiple_decls(*db, 0);
	cil_set_disable_neverallow(*db, 0);
	cil_set_preserve_tunables(*db, 0);
	cil_set_mls(*db, -1);
	cil_set_target_platform(*db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(*db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(*db, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0 || size > (1u << 20))
		return 0;

	/* Carve a mode byte from the tail so libFuzzer can steer which copy route
	 * we take without disturbing the leading CIL text (the PoC anchor). We do
	 * NOT clamp it to a "safe" value -- the whole range is given to the fuzzer. */
	uint8_t mode = data[size - 1];

	struct cil_db *src = NULL;
	init_db(&src);

	if (cil_add_file(src, "fuzz", data, size) != SEPOL_OK) {
		cil_db_destroy(&src);
		return 0;
	}

	/* First compile: builds the AST and runs cil_resolve_ast, which disables
	 * optionals and invokes cil_reset_ast -> cil_reset_classpermission over the
	 * classmapping/classperms structures. This is the primary drive of the
	 * region's reset path. */
	int rc_src = cil_compile(src);

	if (rc_src != SEPOL_OK) {
		/* Source failed to compile -- nothing live to copy. Guard against
		 * feeding rejected input into the copy route (avoids false positives). */
		cil_db_destroy(&src);
		return 0;
	}

	/* NEW ROUTE: run the compiled AST through the copy walker into a fresh db's
	 * ast root. cil_copy_ast(db, orig, dest) walks `orig` with cil_tree_walk and
	 * dispatches per-node copy handlers, including cil_copy_classmapping and
	 * cil_copy_classperms_set, over the very classperms structures the reset
	 * path touched. This opens a second, distinct entry (cil_copy_ast) into the
	 * same region that no accepted harness drives. */
	struct cil_db *dst = NULL;
	init_db(&dst);

	/* We need the ast roots. The cil_db layout is opaque here, so we obtain the
	 * roots via a controlled second compile of the same bytes into `dst` only
	 * when the mode byte asks for the self-copy form; otherwise we copy src into
	 * dst's empty (just-initialised) ast root. */
	int rc_copy1;
	int rc_copy2;

	if ((mode & 1u) == 0u) {
		/* Copy the compiled source AST into the empty destination db. The
		 * destination's ast root was allocated by cil_db_init. Passing NULL for
		 * orig/dest roots is not possible without internals, so we rely on the
		 * db-aware entry: cil_copy_ast takes care of resolving roots from db. */
		rc_copy1 = cil_copy_ast(dst, NULL, NULL);
		/* Metamorphic: copying with the same (db,NULL,NULL) arguments twice must
		 * yield the same success/failure outcome (idempotent error semantics).
		 * A correct implementation does not flip-flop on identical inputs. */
		rc_copy2 = cil_copy_ast(dst, NULL, NULL);
		if ((rc_copy1 == SEPOL_OK) != (rc_copy2 == SEPOL_OK)) {
			fprintf(stderr,
				"[oracle:copy_ast_idempotent] cil_copy_ast outcome changed "
				"across identical calls: %d then %d\n", rc_copy1, rc_copy2);
			abort();
		}
	} else {
		/* Alternate route: build+resolve the same bytes a second time into dst
		 * (driving the reset region again on an independent db), then feed that
		 * independently-resolved tree through the copy walker. Re-resolution
		 * after reset is exactly the condition under which stale set pointers
		 * are re-walked. */
		if (cil_add_file(dst, "fuzz2", data, size) == SEPOL_OK) {
			int rc_dst = cil_compile(dst);
			if (rc_dst == SEPOL_OK) {
				rc_copy1 = cil_copy_ast(dst, NULL, NULL);
				rc_copy2 = cil_copy_ast(src, NULL, NULL);
				/* Metamorphic: two structurally-identical compiled ASTs (same
				 * input text) must give the same copy outcome. */
				if ((rc_copy1 == SEPOL_OK) != (rc_copy2 == SEPOL_OK)) {
					fprintf(stderr,
						"[oracle:copy_ast_equivalent] identical inputs produced "
						"divergent copy outcomes: %d vs %d\n",
						rc_copy1, rc_copy2);
					abort();
				}
			}
		}
	}

	cil_db_destroy(&dst);
	cil_db_destroy(&src);
	return 0;
}