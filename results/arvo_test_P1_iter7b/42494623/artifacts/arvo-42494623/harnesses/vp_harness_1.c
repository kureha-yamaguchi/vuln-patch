/*
# Copyright 2020 Google Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################
*/

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>

#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

/*
 * H2 harness: cil_reset_classperms_set.
 *
 * Root cause: when an anonymous/named classpermission referenced through a
 * classperms_set (SET flavor) lives inside an (optional ...) block that is
 * disabled during cil_resolve_ast, the classpermission backing storage is
 * freed by cil_destroy_classpermission, but the classperms_set->set pointer
 * (and classmapping/classpermissionset list items pointing at it) are left
 * dangling. The subsequent cil_reset_ast pass walks those list items and, for
 * CIL_CLASSPERMS_SET items, calls cil_reset_classperms_set which dereferences
 * the freed set pointer -> cil_reset_classpermission(cp_set->set).
 *
 * This harness differs from the PoC's inline-classperms route by steering the
 * fuzzer toward a NAMED classpermissionset referenced via a classperms_set
 * (SET branch) from a classmap/classmapping inside an optional that gets
 * disabled. We anchor with a scaffold that forces the right CIL dialect and
 * splice the fuzz bytes into the identifier/body fields so the mutator can
 * explore the branch while the parser stays inside the touched region.
 *
 * We keep the reference harness's bytes->API mapping: the fuzz bytes are fed
 * to cil_add_file as the CIL text (no length prefix, no re-encoding). The only
 * divergence is that we wrap/append scaffold text so the SET branch is reached
 * directly instead of waiting for the fuzzer to re-derive the whole grammar.
 */

/*
 * Scaffold template. The fuzz-controlled bytes are spliced in verbatim as the
 * raw tail of a CIL body so that identifiers / permission names / nested
 * optional structure are all under the fuzzer's control. The fixed prefix
 * declares a class, a named classpermissionset, and an optional that both
 * enables and later causes disabling conditions, referencing the
 * classpermissionset via a classmap through a classperms_set SET reference.
 */
static const char kPrefix[] =
    "(class CC (p0 p1))\n"
    "(classorder (CC))\n"
    "(classpermission named_cp)\n"
    "(classpermissionset named_cp (CC (p0 p1)))\n"
    "(classmap cmap (mperm))\n"
    "(optional opt_outer\n"
    "  (optional opt_inner\n"
    "    (classpermission anon_cp)\n"
    "    (classpermissionset anon_cp (CC (p0)))\n"
    "    (classmapping cmap mperm (named_cp anon_cp))\n";

/* Closing parens to balance the two optional blocks after the fuzz tail. */
static const char kSuffix[] = "\n  )\n)\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	enum cil_log_level log_level = CIL_ERR;
	int target = SEPOL_TARGET_SELINUX;
	int disable_dontaudit = 0;
	int multiple_decls = 0;
	int disable_neverallow = 0;
	int preserve_tunables = 0;
	int policyvers = POLICYDB_VERSION_MAX;
	int mls = -1;
	int attrs_expand_generated = 0;
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	/* First carved byte selects between two routes so the fuzzer can explore
	 * both the scaffolded SET-branch dialect and the raw PoC dialect without
	 * losing the recorded seed's validity. */
	int use_scaffold = 1;
	const uint8_t *payload = data;
	size_t payload_len = size;

	if (size >= 1) {
		/* Even first byte -> scaffold wrap; odd -> raw passthrough.
		 * Give libFuzzer the whole selector byte range. */
		use_scaffold = ((data[0] & 1u) == 0u);
		payload = data + 1;
		payload_len = size - 1;
	}

	char *buf = NULL;
	size_t buf_len = 0;

	if (use_scaffold) {
		size_t pre = sizeof(kPrefix) - 1;
		size_t suf = sizeof(kSuffix) - 1;
		buf_len = pre + payload_len + suf;
		buf = (char *)malloc(buf_len + 1);
		if (buf == NULL)
			return 0;
		memcpy(buf, kPrefix, pre);
		if (payload_len)
			memcpy(buf + pre, payload, payload_len);
		memcpy(buf + pre + payload_len, kSuffix, suf);
		buf[buf_len] = '\0';
	} else {
		buf_len = payload_len;
		buf = (char *)malloc(buf_len + 1);
		if (buf == NULL)
			return 0;
		if (buf_len)
			memcpy(buf, payload, buf_len);
		buf[buf_len] = '\0';
	}

	cil_set_log_level(log_level);

	cil_db_init(&db);
	cil_set_disable_dontaudit(db, disable_dontaudit);
	cil_set_multiple_decls(db, multiple_decls);
	cil_set_disable_neverallow(db, disable_neverallow);
	cil_set_preserve_tunables(db, preserve_tunables);
	cil_set_mls(db, mls);
	cil_set_target_platform(db, target);
	cil_set_policy_version(db, policyvers);
	cil_set_attrs_expand_generated(db, attrs_expand_generated);

	/* Same bytes->API mapping as the reference harness: feed the text buffer
	 * to cil_add_file. The scaffold only reshapes the surrounding dialect. */
	if (cil_add_file(db, "fuzz", (const uint8_t *)buf, buf_len) != SEPOL_OK)
		goto exit;

	/* cil_compile drives cil_build_ast -> cil_resolve_ast -> cil_reset_ast,
	 * which is the path that walks the AST and, for CIL_CLASSPERMS_SET list
	 * items, calls cil_reset_classperms_set on a possibly-freed set pointer. */
	if (cil_compile(db) != SEPOL_OK)
		goto exit;

	/* If compilation succeeded, continue to exercise the back end; reset may
	 * also be re-entered via further resolution in build_policydb paths. */
	if (cil_build_policydb(db, &pdb) != SEPOL_OK)
		goto exit;

exit:
	cil_db_destroy(&db);
	sepol_policydb_free(pdb);
	free(buf);
	return 0;
}