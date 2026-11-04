/*
 * Sibling-bug harness for the mosquitto bridge-address config parsing fix.
 *
 * Root cause: config__read_file_core stored a borrowed token pointer (or
 * failed to zero-init the bridge_address struct) into
 * cur_bridge->addresses[...], which config__bridge_cleanup later free()s via
 * config__cleanup. The patch made that one assignment strdup+memset safe.
 *
 * This harness drives the SAME route-in (mosquitto_fuzz_main --test-config
 * -c <file> -> config__parse_args -> config__read -> config__read_file ->
 * config__read_file_core, then config__cleanup -> config__bridge_cleanup ->
 * mosquitto__free) exactly as the reference target does, keeping the recorded
 * PoC's bytes-to-file mapping intact so it remains a valid seed.
 *
 * It diverges by re-entering mosquitto_fuzz_main a second time on the SAME
 * parsed config file. The patched line hardened only the single "address"
 * assignment inside config__read_file_core; a sibling flaw in how other
 * bridge/address-list members are populated and torn down would surface on
 * the second parse/cleanup cycle or on repeated reuse of the allocator paths
 * exercised by config__bridge_cleanup, but not on the first.
 */

#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/* The broker fuzz-only main function. */
extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

static void run_broker(char *filename)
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[100];
	FILE *fptr;

	/* Keep the reference harness's exact bytes-to-file mapping: the whole
	 * input becomes the config file, no length prefix, no re-encoding. This
	 * is what makes the recorded PoC a valid seed. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 1;
	fwrite(data, 1, size, fptr);
	fclose(fptr);

	/* Anchor: first parse+cleanup cycle, identical path to the original
	 * target. This alone reaches config__read_file_core and the
	 * config__cleanup -> config__bridge_cleanup -> mosquitto__free teardown
	 * that the PoC crashed in. */
	run_broker(filename);

	/* Explore: re-parse the SAME file. Each mosquitto_fuzz_main invocation
	 * builds a fresh config, parses it, and tears it down. A sibling
	 * mis-ownership bug (double-free / use of a borrowed pointer in a
	 * bridge-address field the fix did not touch) can depend on allocator
	 * state or on being exercised more than once; re-entering here opens
	 * that route while leaving the first-parse route fully covered. */
	run_broker(filename);

	unlink(filename);

	return 0;
}