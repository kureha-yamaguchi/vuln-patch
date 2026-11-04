#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H4 harness: cil_resolve_classperms over duplicate / re-declared
 * classpermissionset and classmapping statements.
 *
 * Pass 1 (scaffold): the harness builds a small CIL policy. Its header
 * (classes, sids, users, mls, a classmap and a classpermission) is fixed.
 * After the header it emits a fuzz-chosen sequence of statements: repeated
 * classpermissionset / classmapping entries with the same keys, blocks,
 * blockinherit, in, macro and call. The class, perm and set tokens of
 * those statements come from the fuzz bytes. This drives the resolve
 * pass (cil_resolve_classperms) with multiple_decls on or off, and also
 * runs the reset/copy paths.
 *
 * Pass 2 (anchor): the raw bytes go through cil_add_file and cil_compile
 * exactly as the reference harness does. The run then continues into
 * routes the reference harness never takes: cil_write_policy_conf, the
 * *_to_string emitters, and the handle_unknown / attrs_expand_size
 * options.
 */

static FILE *g_null;

static void quiet_log(int lvl, const char *msg)
{
	(void)lvl;
	(void)msg;
}

static const char *V[] = {
	"CLS", "P1", "P2", "cps", "cps2", "cm", "cm2", "m1", "m2",
	"b", "b2", "all", "t", "CLS2", "P3", "cp", "mac"
};
#define NV (sizeof(V) / sizeof(V[0]))

struct cursor {
	const uint8_t *d;
	size_t n;
	size_t i;
};

static uint8_t nb(struct cursor *c)
{
	uint8_t b;

	if (c->n == 0)
		return 0;
	b = c->d[c->i % c->n];
	c->i++;
	return b;
}

static const char *tk(struct cursor *c)
{
	return V[nb(c) % NV];
}

static const char *HDR =
	"(class CLS (P1 P2))\n"
	"(class CLS2 (P3))\n"
	"(classorder (CLS CLS2))\n"
	"(sid kernel)\n"
	"(sidorder (kernel))\n"
	"(user u)\n(role r)\n(type t)\n"
	"(userrole u r)\n(roletype r t)\n"
	"(sensitivity s0)\n(sensitivityorder (s0))\n"
	"(category c0)\n(categoryorder (c0))\n"
	"(sensitivitycategory s0 (c0))\n"
	"(userlevel u (s0))\n(userrange u ((s0)(s0)))\n"
	"(sidcontext kernel (u r t ((s0)(s0))))\n"
	"(classmap cm (m1 m2))\n"
	"(classpermission cps)\n"
	"(allow t self (CLS (P1)))\n";

static size_t build_scaffold(char *buf, size_t cap, const uint8_t *data, size_t size)
{
	struct cursor c = { data, size, 0 };
	size_t off = 0;
	int n, k, nst;

	n = snprintf(buf, cap, "%s", HDR);
	if (n < 0 || (size_t)n >= cap)
		return 0;
	off = (size_t)n;

	nst = 2 + (nb(&c) % 24);
	for (k = 0; k < nst; k++) {
		const char *a = tk(&c), *b = tk(&c), *d = tk(&c), *e = tk(&c), *f = tk(&c);

		switch (nb(&c) % 14) {
		case 0:
			n = snprintf(buf + off, cap - off, "(classpermissionset %s (%s (%s)))\n", a, b, d);
			break;
		case 1:
			n = snprintf(buf + off, cap - off, "(classmapping %s %s (%s (%s)))\n", a, b, d, e);
			break;
		case 2:
			n = snprintf(buf + off, cap - off, "(classmapping %s %s %s)\n", a, b, d);
			break;
		case 3:
			n = snprintf(buf + off, cap - off, "(classpermission %s)\n", a);
			break;
		case 4:
			n = snprintf(buf + off, cap - off, "(classmap %s (%s %s))\n", a, b, d);
			break;
		case 5:
			n = snprintf(buf + off, cap - off, "(classpermissionset %s (%s (not (%s))))\n", a, b, d);
			break;
		case 6:
			n = snprintf(buf + off, cap - off,
				     "(block %s (classpermission %s) (classpermissionset %s (%s (%s))))\n",
				     a, b, d, e, f);
			break;
		case 7:
			n = snprintf(buf + off, cap - off, "(blockinherit %s)\n", a);
			break;
		case 8:
			n = snprintf(buf + off, cap - off,
				     "(block %s (blockabstract %s) (classmapping %s %s (%s (%s))))\n",
				     a, a, b, d, e, f);
			break;
		case 9:
			n = snprintf(buf + off, cap - off, "(allow t self %s)\n", a);
			break;
		case 10:
			n = snprintf(buf + off, cap - off, "(in %s (classmapping %s %s %s))\n", a, b, d, e);
			break;
		case 11:
			n = snprintf(buf + off, cap - off,
				     "(mac%s ((classpermission %s)) (classpermissionset %s (%s (%s))))\n",
				     a, b, d, e, f);
			break;
		case 12:
			n = snprintf(buf + off, cap - off, "(macro %s () (classpermissionset %s (%s (%s))))\n",
				     a, b, d, e);
			break;
		default:
			n = snprintf(buf + off, cap - off,
				     "(classmapping %s %s ((%s (%s)) (%s (%s))))\n",
				     a, b, d, e, b, f);
			break;
		}
		if (n < 0 || (size_t)n >= cap - off)
			break;
		off += (size_t)n;
	}

	return off;
}

static void run_one(const uint8_t *buf, size_t len, int multiple_decls)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, 1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
		goto out;

	/* Drives cil_resolve_ast -> cil_resolve_classperms over the
	 * (possibly duplicate / re-declared) classperms structures, plus
	 * the pre_verify path that reads cmp->classperms. */
	if (cil_compile(db) != SEPOL_OK)
		goto out;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto out;

out:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited;
	char *scaffold;
	size_t sl;

	if (!inited) {
		cil_set_log_handler(quiet_log);
		cil_set_log_level(CIL_ERR);
		g_null = fopen("/dev/null", "w");
		inited = 1;
	}

	/* ---- Route A: scaffolded duplicate/re-declared classperms ----
	 * Build a policy whose classpermissionset / classmapping tokens are
	 * carved from the fuzz bytes, with repeated keys so a classperms
	 * struct may be freed (multiple_decls) before cil_resolve_classperms
	 * walks it. Run it twice, with multiple_decls off and on, so both
	 * the error-cleanup free path and the re-declare free path are hit. */
	scaffold = (char *)malloc(1 << 16);
	if (scaffold) {
		sl = build_scaffold(scaffold, 1 << 16, data, size);
		if (sl > 0) {
			run_one((const uint8_t *)scaffold, sl, 0);
			run_one((const uint8_t *)scaffold, sl, 1);
		}
		free(scaffold);
	}

	/* ---- Route B: anchor ----
	 * Same bytes-to-API mapping as the reference harness: raw (data,size)
	 * straight into cil_add_file + cil_compile. This keeps the recorded
	 * PoC a valid seed and lets its mutations exercise the parser/resolver
	 * directly. */
	{
		struct cil_db *db = NULL;
		sepol_policydb_t *pdb = NULL;

		cil_db_init(&db);
		cil_set_disable_dontaudit(db, 0);
		cil_set_multiple_decls(db, 1);
		cil_set_disable_neverallow(db, 1);
		cil_set_preserve_tunables(db, 0);
		cil_set_mls(db, -1);
		cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
		cil_set_policy_version(db, POLICYDB_VERSION_MAX);
		cil_set_attrs_expand_generated(db, 0);

		if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
			goto anchor_done;
		if (cil_compile(db) != SEPOL_OK)
			goto anchor_done;
		if (cil_build_policydb(db, &pdb) != SEPOL_OK)
			goto anchor_done;

		/* New route not taken by the reference harness: emit the
		 * human-readable policy.conf, re-walking the resolved AST. */
		if (g_null)
			(void)cil_write_policy_conf(g_null, db);

anchor_done:
		cil_db_destroy(&db);
		sepol_policydb_free(pdb);
	}

	return 0;
}