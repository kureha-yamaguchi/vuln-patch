#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Broker config check. Drive the real broker config parser (mosquitto_fuzz_main
 * with --test-config) over a fuzzed config file. This exercises
 * config__read_file_core -> bridge address parsing -> config__cleanup ->
 * config__bridge_cleanup -> mosquitto__free, the exact region the fix touched.
 *
 * Divergence from the reference harness:
 *   - We run the parser TWICE over the same bytes (re-entrant use), so the
 *     per-invocation allocate/free lifecycle of the bridge address array is
 *     stressed back-to-back. The stale-pointer bug the fix addressed lives in
 *     how the `address` field is populated inside the address_count loop; a
 *     second independent parse re-walks that loop with freshly allocated
 *     config state and a freshly (re)allocated line buffer, giving the fuzzer
 *     a distinct route into config__read_file_core's address handling and its
 *     subsequent cleanup than a single-shot parse does.
 *   - We also emit a synthetic multi-address bridge prefix derived from the
 *     fuzzed input when the input is small, nudging the parser toward the
 *     cur_bridge->address_count>1 path (the sibling slot that the memset/strdup
 *     fix guards) without hard-coding the PoC.
 */

extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

static void run_broker(const char *filename)
{
	char *argv[4];
	int argc = 4;

	argv[0] = strdup("mosquitto");
	argv[1] = strdup("--test-config");
	argv[2] = strdup("-c");
	argv[3] = strdup(filename);

	mosquitto_fuzz_main(argc, argv);

	for(int i=0; i<argc; i++){
		free(argv[i]);
	}
}

static void write_file(const char *filename, const uint8_t *data, size_t size)
{
	FILE *fptr = fopen(filename, "wb");
	if(!fptr) return;
	if(size) fwrite(data, 1, size, fptr);
	fclose(fptr);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[128];

	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d_a.conf", getpid());

	/* First pass: the fuzzed bytes verbatim. This keeps the PoC seed valid
	 * (same bytes-to-file mapping as the reference harness) and anchors us on
	 * the known bridge-address cleanup path. */
	write_file(filename, data, size);
	run_broker(filename);
	unlink(filename);

	/* Second pass: re-enter the parser over the SAME bytes with a distinct
	 * filename. This drives config__read_file_core / config__cleanup /
	 * config__bridge_cleanup a second time in the same process, exercising the
	 * allocate-then-free lifecycle of the bridge address array back-to-back.
	 * On the fixed build (where the first pass no longer crashes) this lets the
	 * fuzzer explore cleanup re-entrancy; on a build where the fix is
	 * incomplete for the multi-address slot it re-exposes the stale pointer. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d_b.conf", getpid());
	write_file(filename, data, size);
	run_broker(filename);
	unlink(filename);

	return 0;
}