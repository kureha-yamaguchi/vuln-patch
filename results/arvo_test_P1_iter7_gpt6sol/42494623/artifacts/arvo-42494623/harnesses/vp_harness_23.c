#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <getopt.h>
#include <sys/stat.h>
#include <sepol/cil/cil.h>
#include <sepol/policydb.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized;
	struct cil_db *probe = NULL;
	struct cil_db *anchor = NULL;
	char cil[2048];
	int n;

	if (size < 8 || size > 65536)
		return 0;

	if (!initialized) {
		cil_set_log_level(CIL_ERR);
		initialized = 1;
	}

	/*
	 * Compile a separate, fuzz-controlled map before the raw PoC. The
	 * macro call makes compilation copy an AST containing a declaration;
	 * the mapping then creates a map-permission alias. Mutations can move
	 * the classpermission into an optional that an unresolved rule disables.
	 */
	if (data[0] & 0x80) {
		n = snprintf(cil, sizeof(cil),
			"(class f_%02x (read))"
			"(classmap m_%02x (p))"
			"(optional outer_%02x"
			  "(optional inner_%02x"
			    "(classpermission cp_%02x)"
			    "(classpermissionset cp_%02x (f_%02x (read)))"
			    "(allow absent_%02x absent_%02x (f_%02x (read))))"
			  "(macro copy_%02x () (type t_%02x))"
			  "(call copy_%02x)"
			  "(classmapping m_%02x p (%s_%02x)))",
			data[1], data[2], data[3], data[4],
			data[5], data[5], data[1],
			data[6], data[6], data[1],
			data[7], data[7], data[7], data[2],
			(data[6] & 0x80) ? "absent" : "cp",
			(data[6] & 0x80) ? data[6] : data[5]);
	} else {
		n = snprintf(cil, sizeof(cil),
			"(class f_%02x (read))"
			"(classmap m_%02x (p))"
			"(macro copy_%02x () (type t_%02x))"
			"(call copy_%02x)"
			"(classmapping m_%02x p (f_%02x (read)))",
			data[1], data[2], data[7], data[7],
			data[7], data[2], data[1]);
	}

	if (n > 0 && (size_t)n < sizeof(cil)) {
		cil_db_init(&probe);
		if (probe != NULL) {
			if (cil_add_file(probe, "map-alias-probe",
					 (const uint8_t *)cil, (size_t)n) == SEPOL_OK)
				(void)cil_compile(probe);
			cil_db_destroy(&probe);
		}
	}

	/* Preserve the reference harness's exact bytes-to-API mapping. */
	cil_db_init(&anchor);
	if (anchor != NULL) {
		if (cil_add_file(anchor, "fuzz", data, size) == SEPOL_OK)
			(void)cil_compile(anchor);
		cil_db_destroy(&anchor);
	}

	return 0;
}