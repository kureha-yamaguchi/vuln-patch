/*
 * Sibling-bug harness for the mosquitto bridge-address config parse fix.
 *
 * Route: drive the SAME fuzzed config bytes through mosquitto_fuzz_main twice
 * (re-entrant config read/parse/cleanup cycles), which exercises
 * config__read_file_core -> config__cleanup -> config__bridge_cleanup ->
 * mosquitto__free on each pass. The patched region sits at the head of the
 * bridge "address" token handling; re-parsing stresses whether per-parse
 * allocation/ownership (the strdup the fix added) is consistent across repeated
 * invocations rather than aliasing a shared/borrowed token buffer.
 *
 * Oracle: parsing identical config bytes twice must yield the same outcome.
 * A correct, leak-free, ownership-correct parser is deterministic for the same
 * input file. Divergence between the two identical runs indicates residual
 * cross-parse state corruption in the touched region.
 */

#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/* The broker fuzz-only main function. */
extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

static int run_broker(const char *filename)
{
	char *argv[4];
	int argc = 4;

	argv[0] = strdup("mosquitto");
	argv[1] = strdup("--test-config");
	argv[2] = strdup("-c");
	argv[3] = strdup(filename);

	int rc = mosquitto_fuzz_main(argc, argv);

	for(int i=0; i<argc; i++){
		free(argv[i]);
	}
	return rc;
}

static int write_config(const char *filename, const uint8_t *data, size_t size)
{
	FILE *fptr = fopen(filename, "wb");
	if(!fptr) return -1;
	if(size){
		fwrite(data, 1, size, fptr);
	}
	fclose(fptr);
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[128];

	/* Keep the reference harness's bytes-to-API mapping: the fuzzed bytes ARE
	 * the config file contents, written verbatim, no length prefix, no
	 * re-encoding. This preserves the recorded PoC as a valid seed. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d_a.conf", (int)getpid());

	if(write_config(filename, data, size) != 0) return 0;

	/* First parse pass: drives config__read_file_core and, on teardown,
	 * config__cleanup -> config__bridge_cleanup -> mosquitto__free. On the
	 * vulnerable build the recorded PoC crashes here; on the fixed build the
	 * run completes and we proceed to the re-entrant second pass. */
	int rc1 = run_broker(filename);

	/* Second parse pass over the IDENTICAL file. This re-enters the entire
	 * config read/cleanup machinery a second time within the same process,
	 * exercising repeated allocation and free of the bridge address tokens that
	 * the fix now strdup()s. A deterministic parser must return the same result
	 * for the same input both times. */
	int rc2 = run_broker(filename);

	unlink(filename);

	/* Metamorphic / idempotence oracle: identical config bytes parsed twice in
	 * the same process must agree. A divergence indicates cross-parse state
	 * leakage or ownership confusion in the touched bridge-address region that
	 * no sanitizer flags on its own (no overt crash, just inconsistent state).
	 * Guard against the normal case where both reject or both accept. */
	if(rc1 != rc2){
		fprintf(stderr,
			"[oracle:config-reparse-divergence] identical config parsed twice "
			"returned %d then %d\n", rc1, rc2);
		std::abort();
	}

	return 0;
}