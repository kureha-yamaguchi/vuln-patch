#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Public API declared in sepol/cil/cil.h:
 *   int cil_write_policy_conf(FILE *out, struct cil_db *db);
 * This drives cil_block_te_rules_to_policy -> cil_tree_walk, a tree-walk
 * caller into the region that no accepted harness reaches. */
extern int cil_write_policy_conf(FILE *out, struct cil_db *db);

static char *write_conf_to_buf(struct cil_db *db, size_t *out_len)
{
	char *buf = NULL;
	size_t len = 0;
	FILE *f = open_memstream(&buf, &len);
	if (f == NULL)
		return NULL;

	int rc = cil_write_policy_conf(f, db);
	fclose(f);

	if (rc != SEPOL_OK) {
		free(buf);
		return NULL;
	}
	*out_len = len;
	return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;

	if (size == 0)
		return 0;

	cil_set_log_level(CIL_ERR);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	/* Keep the reference harness's byte-to-API mapping EXACTLY so the
	 * recorded PoC is a valid seed: pass (data, size) straight to
	 * cil_add_file, no prefix, no re-encoding. */
	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	/* cil_compile runs build_ast -> resolve_ast -> post_process; the PoC's
	 * use-after-free is reached inside this call via cil_pre_verify. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: after a successful compile, emit the policy.conf text.
	 * cil_write_policy_conf walks the AST through cil_block_te_rules_to_policy
	 * -> cil_tree_walk -> cil_tree_walk_core, a tree-walk entry into the
	 * region distinct from the pre-verify path. The same resolved/reset
	 * classperms state is dereferenced here, following any dangling
	 * cil_classperms pointers left by the reset path. */
	size_t len1 = 0, len2 = 0;
	char *b1 = write_conf_to_buf(db, &len1);
	if (b1 != NULL) {
		/* Metamorphic idempotence oracle: emitting the policy.conf text a
		 * second time from the same (unchanged) compiled db must produce
		 * byte-identical output. A difference means the emission path
		 * mutated or dereferenced freed/aliased state, which no correct
		 * implementation would do. */
		char *b2 = write_conf_to_buf(db, &len2);
		if (b2 != NULL) {
			if (len1 != len2 || memcmp(b1, b2, len1) != 0) {
				fprintf(stderr,
					"[oracle:policyconf-idempotent] "
					"cil_write_policy_conf produced differing "
					"output on repeated calls (%zu vs %zu bytes)\n",
					len1, len2);
				abort();
			}
			free(b2);
		}
		free(b1);
	}

exit:
	cil_db_destroy(&db);
	return 0;
}