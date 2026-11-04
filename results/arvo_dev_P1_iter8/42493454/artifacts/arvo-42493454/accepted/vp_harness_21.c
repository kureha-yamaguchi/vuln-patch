#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H3: __evaluate_map_perm_classperms
 *
 * Route: cil_compile -> cil_post_process -> cil_post_db -> __evaluate_map_class
 *        -> cil_symtab_map -> __evaluate_map_perm_classperms
 *        -> __evaluate_classperms_list over cmp->classperms
 *
 * Variant: a classmapping to a real kernel class (non-set, non-map) placed
 * inside an optional that later fails to resolve (so the optional is disabled,
 * the AST reset+re-resolved, and the borrowed classperms freed). Post-db
 * evaluation then walks the map perm's classperms list and may dereference a
 * freed cil_classperms.
 *
 * We keep the reference harness's byte-to-API mapping intact: the fuzz bytes
 * are handed to cil_add_file() unchanged (no length prefix, no re-encoding).
 * We SPLICE a scaffold before them in a *separate* AST file so the PoC still
 * parses as its own translation unit, while our H3 dialect primes the
 * post-db map-class evaluation path.
 */

/* Fixed scaffold that forces the H3 shape: a map class declared outside an
 * optional, a real kernel class with real perms, and a classmapping that
 * binds the map perm to the real class's perm -- placed inside an optional
 * that is disabled by an unresolvable reference. */
static const char H3_SCAFFOLD_HEAD[] =
	"(class realc (rp))\n"
	"(classorder (realc))\n"
	"(classmap cm (mp))\n";

/* The optional body is partly built from fuzz bytes (perm/class/attr names)
 * so libFuzzer owns the controlling fields; a trailing unresolvable
 * typeattributeset forces the optional to be disabled. */

static void append(char **buf, size_t *len, size_t *cap, const char *s, size_t n)
{
	if (*len + n + 1 > *cap) {
		size_t nc = (*cap == 0) ? 256 : *cap;
		while (*len + n + 1 > nc)
			nc *= 2;
		char *nb = realloc(*buf, nc);
		if (!nb)
			return;
		*buf = nb;
		*cap = nc;
	}
	memcpy(*buf + *len, s, n);
	*len += n;
	(*buf)[*len] = '\0';
}

/* sanitize fuzz bytes into a short CIL identifier; fall back to a default */
static void carve_ident(const uint8_t *data, size_t size, size_t off,
			size_t maxn, char *out, const char *fallback)
{
	size_t j = 0;
	for (size_t i = off; i < size && j < maxn; i++) {
		uint8_t c = data[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '_') {
			out[j++] = (char)c;
		} else if (c == ' ' || c == '\n' || c == ')' || c == '(') {
			break;
		}
	}
	if (j == 0) {
		strncpy(out, fallback, maxn);
		out[maxn] = '\0';
	} else {
		out[j] = '\0';
	}
}

static struct cil_db *make_db(void)
{
	struct cil_db *db = NULL;
	cil_db_init(&db);
	if (!db)
		return NULL;
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 1);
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
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0)
		return 0;

	/* ---- carve controlling fields from the fuzz bytes ---- */
	char permname[33];
	char classname[33];
	char typename[33];
	carve_ident(data, size, 0, 16, permname, "rp");
	carve_ident(data, size, size / 3, 16, classname, "realc");
	carve_ident(data, size, (2 * size) / 3, 16, typename, "undeclared_t");

	/* ---- build the H3 scaffold, splicing fuzzed names into the fields
	 *      that matter (perm/class/attr) and leaving the fuzzer the whole
	 *      range of those identifiers ---- */
	char *scaf = NULL;
	size_t slen = 0, scap = 0;

	append(&scaf, &slen, &scap, H3_SCAFFOLD_HEAD, sizeof(H3_SCAFFOLD_HEAD) - 1);

	/* optional that WILL be disabled: it contains a classmapping to a real
	 * kernel class, plus an unresolvable typeattributeset to force failure */
	append(&scaf, &slen, &scap, "(optional h3opt\n", 16);
	append(&scaf, &slen, &scap, "  (classmapping cm mp (realc (rp)))\n",
	       (size_t)strlen("  (classmapping cm mp (realc (rp)))\n"));
	/* second classmapping using fuzz-controlled names (may or may not
	 * resolve; drives the perm/class fields) */
	{
		char line[256];
		int n = snprintf(line, sizeof(line),
				 "  (classmapping cm mp (%s (%s)))\n",
				 classname, permname);
		if (n > 0)
			append(&scaf, &slen, &scap, line, (size_t)n);
		/* unresolvable reference forces the optional to be disabled */
		n = snprintf(line, sizeof(line),
			     "  (typeattributeset %s (nonexist_t))\n", typename);
		if (n > 0)
			append(&scaf, &slen, &scap, line, (size_t)n);
	}
	append(&scaf, &slen, &scap, ")\n", 2);

	/* ---------- NEW ROUTE (exploration on the FIXED build) ----------
	 * Build a db from scaffold ONLY and run the policy-conf writer path,
	 * driving the H3 dialect through a public API combination before the
	 * anchored compile of the real PoC bytes. This exercises the
	 * post-db map-class evaluation over a classmapping-in-disabled-optional
	 * shape that the fuzzer can mutate via the carved identifiers. */
	if (scaf && slen > 0) {
		struct cil_db *sdb = make_db();
		if (sdb) {
			if (cil_add_file(sdb, "h3", (const uint8_t *)scaf, slen) == SEPOL_OK) {
				if (cil_compile(sdb) == SEPOL_OK) {
					/* reach post-db evaluated AST through a
					 * distinct public entry: policy.conf writer */
					FILE *dn = fopen("/dev/null", "w");
					if (dn) {
						cil_write_policy_conf(dn, sdb);
						fclose(dn);
					}
				}
			}
			cil_db_destroy(&sdb);
		}
	}

	free(scaf);

	/* ---------- ANCHOR: the recorded PoC bytes, mapped to the API
	 * exactly as the reference harness does (data,size -> cil_add_file,
	 * then cil_compile, cil_build_policydb, write). ---------- */
	struct cil_db *db = make_db();
	if (!db)
		return 0;

	sepol_policydb_t *pdb = NULL;
	struct sepol_policy_file *pf = NULL;
	FILE *dev_null = NULL;

	if (cil_add_file(db, "fuzz", data, size) != SEPOL_OK)
		goto exit;

	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

	if (sepol_policydb_optimize(pdb) != SEPOL_OK)
		goto exit;

	dev_null = fopen("/dev/null", "w");
	if (dev_null == NULL)
		goto exit;

	if (sepol_policy_file_create(&pf) != 0)
		goto exit;

	sepol_policy_file_set_fp(pf, dev_null);

	if (sepol_policydb_write(pdb, pf) != 0)
		goto exit;

exit:
	if (dev_null != NULL)
		fclose(dev_null);
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	sepol_policy_file_free(pf);
	return 0;
}