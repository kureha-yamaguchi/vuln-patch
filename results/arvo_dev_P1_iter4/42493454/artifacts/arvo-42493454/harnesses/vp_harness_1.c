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
 * H2: __cil_verify_classpermission
 *
 * Root cause: the pre-verification tree walk (cil_pre_verify ->
 * __cil_pre_verify_helper) trusts that every classperms list reachable
 * from a map class / classpermission node is still live and consistent.
 * A malformed (classmapping ...) / (classpermission ...) whose classperms
 * were torn down during build/resolve leaves dangling classperms /
 * classperms_set pointers that __cil_verify_classperms dereferences.
 *
 * The PoC drove the MAP_PERM branch via a map class. This harness drives
 * the sibling CIL_CLASSPERMISSION case: __cil_pre_verify_helper's
 * CIL_CLASSPERMISSION switch arm calls __cil_verify_classpermission,
 * which is a distinct caller of __cil_verify_classperms that passes a
 * classpermission->classperms list that can likewise dangle after
 * cil_destroy_classperms_list.
 *
 * Anchor: we keep the reference harness's bytes-to-API mapping exactly
 * (cil_add_file(db, "fuzz", data, size) + cil_compile), so the recorded
 * PoC remains a valid seed. We then splice the fuzz bytes into a
 * scaffold that primes the classpermission dialect, biasing the fuzzer
 * towards the classpermission flavor while still letting it reach the
 * original map-class path through mutation of the raw-body variant.
 */

static void run_cil(const uint8_t *buf, size_t len)
{
	struct cil_db *db = NULL;
	sepol_policydb_t *pdb = NULL;

	cil_db_init(&db);
	if (db == NULL)
		return;

	cil_set_disable_dontaudit(db, 0);
	cil_set_multiple_decls(db, 0);
	cil_set_disable_neverallow(db, 0);
	cil_set_preserve_tunables(db, 0);
	cil_set_mls(db, -1);
	cil_set_target_platform(db, SEPOL_TARGET_SELINUX);
	cil_set_policy_version(db, POLICYDB_VERSION_MAX);
	cil_set_attrs_expand_generated(db, 0);

	if (cil_add_file(db, "fuzz", buf, len) != SEPOL_OK)
		goto exit;

	/* cil_compile -> cil_post_process -> cil_pre_verify ->
	 * cil_tree_walk -> __cil_pre_verify_helper ->
	 * __cil_verify_classpermission / __cil_verify_map_class */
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
	static int initialized = 0;
	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/*
	 * Mode selector: first byte picks how we present the fuzz bytes.
	 * This is NOT clamped to a "safe" value -- the fuzzer owns it.
	 *   mode 0: raw body, exactly the reference-harness mapping
	 *           (keeps the recorded PoC valid as a seed).
	 *   mode != 0: wrap the remaining bytes inside a classpermission
	 *           scaffold so we start inside the right dialect and the
	 *           CIL_CLASSPERMISSION pre_verify branch is exercised.
	 */
	uint8_t mode = data[0];
	const uint8_t *body = data + 1;
	size_t body_len = size - 1;

	if (mode == 0) {
		/* Direct: preserve the original bytes-to-API mapping. */
		run_cil(data, size);
		return 0;
	}

	/*
	 * Scaffold variant. Fixed header gives the compiler the minimal
	 * context a policy needs (initial SID + sidorder + a class), then
	 * we splice the fuzz body into a (classpermission ...) expression.
	 * The trailing fuzzed body becomes the classperms expression, so
	 * the fuzzer controls the class / perm names and set references
	 * that __cil_verify_classpermission -> __cil_verify_classperms
	 * will dereference.
	 */
	static const char header[] =
		"(sid SID)\n"
		"(sidorder (SID))\n"
		"(class c (p q))\n"
		"(classpermission cp)\n"
		"(classpermissionset cp (c (p)))\n"
		"(classmapping mapc mp (cp))\n"
		"(classpermission fuzzcp ";

	static const char footer[] = ")\n";

	size_t hlen = sizeof(header) - 1;
	size_t flen = sizeof(footer) - 1;
	size_t total = hlen + body_len + flen;

	char *out = (char *)malloc(total + 1);
	if (out == NULL)
		return 0;

	memcpy(out, header, hlen);
	if (body_len)
		memcpy(out + hlen, body, body_len);
	memcpy(out + hlen + body_len, footer, flen);
	out[total] = '\0';

	run_cil((const uint8_t *)out, total);

	free(out);
	return 0;
}