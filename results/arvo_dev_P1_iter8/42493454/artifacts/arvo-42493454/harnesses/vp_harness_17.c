#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Build a CIL policy that exercises H2: multiple nested optionals, each
 * holding a classmapping / classpermissionset plus an unresolvable
 * reference that forces the optional to be disabled, so cil_reset_ast
 * runs several reset passes over shared classperms. The classmap and the
 * named classpermission are declared OUTSIDE the optionals so their map
 * perms / classperms list items end up borrowing structures owned by the
 * disabled (and destroyed) subtrees. */
static char *build_policy(const uint8_t *data, size_t size, size_t *out_len)
{
	/* Carve a nesting depth and a name-salt byte from the fuzz input. */
	unsigned depth = 1;
	unsigned char salt = 'a';
	if (size >= 1)
		depth = (data[0] % 6) + 1;      /* 1..6 nested optionals */
	if (size >= 2)
		salt = 'a' + (data[1] % 26);    /* vary names */

	/* The remaining bytes are spliced in verbatim as an extra free-form
	 * CIL fragment, so libFuzzer mutations feed real parser input (the
	 * recorded PoC is prose CIL, so this keeps it a valid seed). */
	const uint8_t *payload = (size > 2) ? data + 2 : data;
	size_t payload_len = (size > 2) ? size - 2 : 0;

	/* Generous buffer. */
	size_t cap = 8192 + payload_len + depth * 512;
	char *buf = (char *)malloc(cap);
	if (!buf)
		return NULL;
	size_t n = 0;

#define APPEND(str) do { \
	size_t _l = strlen(str); \
	if (n + _l + 1 < cap) { memcpy(buf + n, (str), _l); n += _l; } \
} while (0)

	/* --- prelude: the minimum the PoC establishes --- */
	APPEND("(sid SID)\n");
	APPEND("(sidorder (SID))\n");
	APPEND("(type security_t)\n");
	APPEND("(type unlabeled_t)\n");
	APPEND("(class CLASS (perm_a perm_b))\n");
	APPEND("(classorder (CLASS))\n");

	/* A real map class declared OUTSIDE any optional: its map perm's
	 * classperms list will borrow items created when classmappings
	 * resolve. */
	APPEND("(classmap MAPC (map_perm1 map_perm2))\n");

	/* A named classpermission declared outside the optionals. */
	APPEND("(classpermission NAMEDCP)\n");

	/* --- nested optionals, each with a reset-triggering unresolvable ref
	 * and a classmapping / classpermissionset referencing the outside
	 * declarations. --- */
	unsigned i;
	for (i = 0; i < depth; i++) {
		char line[256];
		snprintf(line, sizeof(line), "(optional opt_%c_%u\n", salt, i);
		APPEND(line);

		/* classmapping that appends borrowed items to MAPC's map perm */
		snprintf(line, sizeof(line),
			 "  (classmapping MAPC map_perm1 (CLASS (perm_a)))\n");
		APPEND(line);

		/* classpermissionset feeding the outside named classpermission */
		snprintf(line, sizeof(line),
			 "  (classpermissionset NAMEDCP (CLASS (perm_b)))\n");
		APPEND(line);

		/* anonymous-ish allow referencing undeclared type to force the
		 * optional to fail resolution -> disabled -> reset pass */
		snprintf(line, sizeof(line),
			 "  (allow undeclared_type_%c_%u self (CLASS (perm_a)))\n",
			 salt, i);
		APPEND(line);
	}
	/* close all optionals */
	for (i = 0; i < depth; i++)
		APPEND(")\n");

	/* splice the fuzz payload after everything, so mutations can add or
	 * perturb statements while the scaffold stays parseable */
	if (payload_len && n + payload_len + 2 < cap) {
		buf[n++] = '\n';
		memcpy(buf + n, payload, payload_len);
		n += payload_len;
	}

	buf[n] = '\0';
#undef APPEND
	*out_len = n;
	return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cil_db *db = NULL;
	char *policy = NULL;
	size_t policy_len = 0;
	char *conf = NULL;
	size_t conf_len = 0;

	cil_set_log_level(CIL_ERR);

	policy = build_policy(data, size, &policy_len);
	if (!policy)
		return 0;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);        /* allow repeated decls across copies */
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const char *)policy, policy_len) != SEPOL_OK)
		goto exit;

	/* cil_compile runs: build_ast -> resolve_ast (optionals disabled ->
	 * cil_reset_ast -> cil_reset_class -> cil_reset_classperms, several
	 * passes for nested optionals) -> fqn_qualify -> post_process
	 * (pre_verify -> __cil_verify_map_class -> __verify_map_perm_classperms
	 * -> __cil_verify_classperms over the reset classperms). This is the
	 * anchored path that reaches the faulting region. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* NEW ROUTE: cil_write_policy_conf walks the resolved/reset AST via
	 * cil_block_te_rules_to_policy -> cil_tree_walk over the same
	 * classmapping / classperms state. No accepted harness drives this
	 * entry point, and it re-reads classperms that the reset passes
	 * touched -- a second, distinct consumer of the shared-pointer
	 * assumption the fix relies on. */
	if (cil_write_policy_conf(db, &conf, &conf_len) == SEPOL_OK) {
		if (conf) {
			/* touch the buffer so the walk's output is materialised */
			volatile char sink = 0;
			size_t j;
			for (j = 0; j < conf_len; j++)
				sink = (char)(sink ^ conf[j]);
			(void)sink;
			free(conf);
			conf = NULL;
		}
	}

exit:
	if (conf)
		free(conf);
	cil_db_destroy(&db);
	free(policy);
	return 0;
}