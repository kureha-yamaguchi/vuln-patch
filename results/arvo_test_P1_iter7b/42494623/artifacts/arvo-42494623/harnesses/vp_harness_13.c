#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a CIL db from a NUL-safe buffer and compile it. */
static struct cil_db *compile_text(const char *buf, size_t len)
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

	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, len) != SEPOL_OK) {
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
	cil_set_log_level(CIL_ERR);

	/* Carve a single control byte: it steers which scaffold variant we
	 * splice the fuzzed bytes into, so libFuzzer can explore several ways
	 * of placing a classpermissionset that references a classpermission
	 * inside a disabled optional. Give the fuzzer the whole range. */
	uint8_t mode = 0;
	const uint8_t *payload = data;
	size_t plen = size;
	if (size >= 1) {
		mode = data[0];
		payload = data + 1;
		plen = size - 1;
	}

	/*
	 * Scaffold that drives execution into the CIL_CLASSPERMISSIONSET reset
	 * branch (H10).  The classpermission named "cp_disabled" is declared
	 * inside an (optional ...) block.  A mandatory boolean/tunable or a
	 * require that fails forces the optional to be disabled during
	 * resolution, so the classpermission datum is destroyed.  The
	 * classpermissionset "cps_ref" references that classpermission; when
	 * cil_resolve_ast loops back and calls cil_reset_ast, __cil_reset_node
	 * hits the CIL_CLASSPERMISSIONSET case -> cil_reset_classpermissionset
	 * -> cil_reset_classperms_list over a possibly-dangling set pointer.
	 *
	 * The fuzzed payload is spliced into the optional body so mutations can
	 * reshape declarations/order while keeping the reset route live.
	 */
	static const char *prefix_variants[] = {
		/* variant 0: classpermissionset outside optional, cp inside */
		"(class char_w (read write))\n"
		"(classorder (char_w))\n"
		"(optional opt_a\n"
		"  (classpermission cp_disabled)\n"
		"  (classpermissionset cp_disabled (char_w (read)))\n",
		/* variant 1: classpermissionset referencing cp declared in a
		 * nested optional, with an extra mandatory requirement */
		"(class char_w (read write))\n"
		"(classorder (char_w))\n"
		"(optional opt_b\n"
		"  (optional opt_c\n"
		"    (classpermission cp_disabled)\n"
		"  )\n"
		"  (classpermissionset cps_ref (char_w (read)))\n"
		"  (classmap files (all))\n"
		"  (classmapping files all (cp_disabled))\n",
		/* variant 2: classpermissionset with a SET reference to the
		 * anonymous classpermission inside the optional */
		"(class char_w (read write))\n"
		"(classorder (char_w))\n"
		"(optional opt_d\n"
		"  (classpermission cp_disabled (char_w (read)))\n"
		"  (classpermissionset cps_set cp_disabled)\n"
		"  (classmap maps (x))\n"
		"  (classmapping maps x (cp_disabled))\n",
	};
	static const char *suffix_variants[] = {
		/* close optional, then reference something undefined so the
		 * optional gets disabled during resolution */
		")\n"
		"(allow cps_undefined_type self (char_w (read)))\n",
		")\n"
		"(roletype undefined_role undefined_type)\n",
		")\n"
		"(typeattributeset undef_attr (undef_type))\n",
	};

	size_t nvariants = sizeof(prefix_variants) / sizeof(prefix_variants[0]);
	size_t v = (size_t)(mode % nvariants);

	const char *prefix = prefix_variants[v];
	const char *suffix = suffix_variants[v];
	size_t plen_prefix = strlen(prefix);
	size_t plen_suffix = strlen(suffix);

	/* Total: prefix + payload + newline + suffix + NUL */
	size_t total = plen_prefix + plen + 1 + plen_suffix + 1;
	char *buf = (char *)malloc(total);
	if (buf == NULL)
		return 0;

	size_t off = 0;
	memcpy(buf + off, prefix, plen_prefix);
	off += plen_prefix;
	if (plen > 0) {
		memcpy(buf + off, payload, plen);
		off += plen;
	}
	buf[off++] = '\n';
	memcpy(buf + off, suffix, plen_suffix);
	off += plen_suffix;
	buf[off] = '\0';

	/* Primary route: compile the scaffolded text.  This drives
	 * cil_compile -> cil_resolve_ast -> (optional disabled) ->
	 * cil_reset_ast -> __cil_reset_node CIL_CLASSPERMISSIONSET case. */
	struct cil_db *db = compile_text(buf, off);

	free(buf);

	if (db == NULL)
		return 0;

	/* New route (not exercised by the accepted set): walk the resolved AST
	 * with cil_find_matching_avrule_in_ast, which re-enters cil_tree_walk
	 * over the same post-reset AST.  This exercises the region through a
	 * different public-ish entry path and can surface stale classperms
	 * references that survived the reset pass. */
	if (db->ast != NULL && db->ast->root != NULL) {
		struct cil_list *matching = NULL;
		cil_list_init(&matching, CIL_LIST_ITEM);
		/* match_self=1 with a NULL target exercises the walk/collect
		 * logic without needing a concrete avrule target. */
		(void)cil_find_matching_avrule_in_ast(db->ast->root,
						      CIL_AVRULE,
						      NULL,
						      matching,
						      1);
		cil_list_destroy(&matching, 0);
	}

	cil_db_destroy(&db);
	return 0;
}