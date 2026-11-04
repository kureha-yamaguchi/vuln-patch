#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/* Minimal valid CIL base needed for a buildable policy. The fuzzer-controlled
 * bytes are spliced into an optional body so that an unresolvable reference
 * there causes the resolver to disable the optional and reset/re-resolve,
 * destroying the classmapping subtree while the map-class perm's classperms
 * list may still reference the freed items. A second valid mapping is emitted
 * so pre_verify and post-db __evaluate_map_class see a non-NULL list. */
static const char *PREFIX =
	"(sid SID)\n"
	"(sidorder (SID))\n"
	"(type security_t)\n"
	"(type unlabeled_t)\n"
	"(class file (read write open))\n"
	"(classorder (file))\n"
	"(classmap mymap (mperm1 mperm2))\n"
	/* a fully valid mapping -> list non-NULL for the map perm */
	"(classmapping mymap mperm1 (file (read)))\n"
	"(sensitivity s0)\n"
	"(sensitivityorder (s0))\n"
	"(category c0)\n"
	"(categoryorder (c0))\n"
	"(level systemlow (s0))\n"
	"(level systemhigh (s0 (c0)))\n"
	"(levelrange low_high (systemlow systemhigh))\n"
	"(user system_u)\n"
	"(role system_r)\n"
	"(userrole system_u system_r)\n"
	"(userlevel system_u systemlow)\n"
	"(userrange system_u low_high)\n"
	"(roletype system_r security_t)\n"
	"(roletype system_r unlabeled_t)\n"
	"(context sysctx (system_u system_r security_t systemlow))\n"
	"(sidcontext SID sysctx)\n"
	/* The optional below holds a second mapping plus the fuzzed body.
	 * An unresolvable reference inside here causes the optional to be
	 * disabled, destroying this subtree's classmapping while the outer
	 * map perm list may still reference it. */
	"(optional opt1\n"
	"  (classmapping mymap mperm2 (file (write)))\n";

static const char *SUFFIX = "\n)\n";

static void run_compile(const char *policy, size_t len, int do_build)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, 1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", (const uint8_t *)policy, len) != SEPOL_OK)
		goto out;

	/* cil_compile runs resolve (optional disable + reset) then
	 * cil_post_process -> cil_post_db -> __evaluate_map_class, which
	 * walks the same map-perm classperms list via cil_symtab_map. */
	if (cil_compile(db) != SEPOL_OK)
		goto out;

	if (do_build) {
		/* New route into the region: drive the resolved AST through
		 * cil_build_policydb, exercising the post-db evaluated map
		 * classes' classperms again during binary generation. */
		if (cil_build_policydb(db, &pdb) != SEPOL_OK)
			goto out;
	}

out:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	/* Carve the fuzzed body; it becomes the trailing content of the
	 * optional (after the valid second mapping). The fuzzer can insert
	 * unresolvable references, extra classmappings, nested map classes,
	 * classpermissionsets, etc. */
	size_t plen = strlen(PREFIX);
	size_t slen = strlen(SUFFIX);
	size_t total = plen + size + slen + 1;

	char *buf = (char *)malloc(total);
	if (!buf)
		return 0;

	memcpy(buf, PREFIX, plen);
	if (size)
		memcpy(buf + plen, data, size);
	memcpy(buf + plen + size, SUFFIX, slen);
	buf[plen + size + slen] = '\0';

	size_t policy_len = plen + size + slen;

	/* Primary route: compile + build policydb, driving the input through
	 * resolve/reset then cil_post_db's __evaluate_map_class and then the
	 * binary emission path. */
	run_compile(buf, policy_len, 1);

	/* Metamorphic / determinism oracle: compiling the SAME input twice on
	 * independent cil_db instances must yield the same compile outcome.
	 * If the first compile leaves dangling state that the second avoids (or
	 * vice versa) that is a genuine disagreement no sanitizer flags on its
	 * own. We only report when both runs completed without crashing. */
	{
		struct cil_db *d1 = NULL, *d2 = NULL;
		int r1, r2;

		cil_db_init(&d1);
		cil_set_mls(d1, 1);
		cil_set_target_platform(d1, SEPOL_TARGET_SELINUX);
		cil_set_policy_version(d1, POLICYDB_VERSION_MAX);
		if (cil_add_file(d1, "fuzz", (const uint8_t *)buf, policy_len) == SEPOL_OK)
			r1 = cil_compile(d1);
		else
			r1 = -1;
		cil_db_destroy(&d1);

		cil_db_init(&d2);
		cil_set_mls(d2, 1);
		cil_set_target_platform(d2, SEPOL_TARGET_SELINUX);
		cil_set_policy_version(d2, POLICYDB_VERSION_MAX);
		if (cil_add_file(d2, "fuzz", (const uint8_t *)buf, policy_len) == SEPOL_OK)
			r2 = cil_compile(d2);
		else
			r2 = -1;
		cil_db_destroy(&d2);

		/* Normalise to success/failure booleans; the exact error code may
		 * legitimately vary, but "accepts" vs "rejects" must be stable for
		 * any correct implementation processing identical bytes. */
		int ok1 = (r1 == SEPOL_OK);
		int ok2 = (r2 == SEPOL_OK);
		if (ok1 != ok2) {
			fprintf(stderr,
				"[oracle:compile-determinism] identical input "
				"compiled to different accept/reject outcomes "
				"(%d vs %d)\n", r1, r2);
			abort();
		}
	}

	free(buf);
	return 0;
}