#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H6: cil_copy_classmapping sibling probe.
 *
 * Root cause: a classpermission/classmapping referenced through a
 * classperms list can be freed when an optional that declares it is
 * disabled during resolution; the copy path (cil_copy_classmapping ->
 * cil_copy_classperms_list) duplicates list items that point at this
 * data, and the reset/resolve passes later dereference the stale
 * pointers.
 *
 * Route taken here (new vs the anchored PoC route): the fuzz bytes are
 * spliced into a (macro ...) body invoked by (call ...) placed inside an
 * (optional ...) block.  cil_build_ast/cil_copy_ast must expand the macro,
 * which runs cil_copy_classmapping on the classmapping in the macro body,
 * producing a copied classperms list before resolution touches it.  The
 * same (data,size) bytes are passed to cil_add_file as the reference
 * harness does, so the recorded PoC remains a valid seed for the splice.
 */

/* Build a CIL document that forces the copy path. The fuzz payload is
 * dropped verbatim into the macro body and into a bare splice region so
 * mutations can reach both the parser directly and the macro/copy route. */
static char *build_container(const uint8_t *data, size_t size, size_t *out_len)
{
	static const char pre[] =
		"(class CLS (P))\n"
		"(classorder (CLS))\n"
		"(optional OPT_H6\n"
		"  (classpermission CPH6)\n"
		"  (classpermissionset CPH6 (CLS (P)))\n"
		"  (macro MH6 ((classpermission ARG))\n"
		"    (classmapping MAPH6 MPERM (ARG))\n";
	/* fuzz bytes get injected between pre and mid (inside the macro body) */
	static const char mid[] =
		"  )\n"
		"  (classmap MAPH6 (MPERM))\n"
		"  (call MH6 (CPH6))\n"
		")\n";

	size_t n = sizeof(pre) - 1 + size + sizeof(mid) - 1 + size;
	char *buf = (char *)malloc(n + 1);
	if (!buf)
		return NULL;

	size_t off = 0;
	memcpy(buf + off, pre, sizeof(pre) - 1);
	off += sizeof(pre) - 1;
	/* splice 1: inside macro body */
	memcpy(buf + off, data, size);
	off += size;
	memcpy(buf + off, mid, sizeof(mid) - 1);
	off += sizeof(mid) - 1;
	/* splice 2: at top level after the optional, so raw PoC bytes still
	 * parse as sibling statements and mutations reach the parser directly */
	memcpy(buf + off, data, size);
	off += size;
	buf[off] = '\0';

	*out_len = off;
	return buf;
}

static void run_one(const uint8_t *in, size_t in_size)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", in, in_size) != SEPOL_OK)
		goto exit;

	/* cil_compile -> cil_build_ast -> (macro/call expansion) ->
	 * cil_copy_ast -> cil_copy_classmapping, then cil_resolve_ast ->
	 * cil_reset_ast over the copied classperms list. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	if (!inited) {
		cil_set_log_level(CIL_ERR);
		inited = 1;
	}

	if (size == 0 || size > (1u << 16))
		return 0;

	/* Route A (new): drive the same bytes through the macro/call+copy
	 * container so the copy path builds the classperms list before the
	 * reset/resolve passes walk it. */
	size_t clen = 0;
	char *container = build_container(data, size, &clen);
	if (container) {
		run_one((const uint8_t *)container, clen);
		free(container);
	}

	/* Route B (anchor): also feed the raw bytes exactly as the reference
	 * harness does, keeping the recorded PoC a valid seed. */
	run_one(data, size);

	return 0;
}