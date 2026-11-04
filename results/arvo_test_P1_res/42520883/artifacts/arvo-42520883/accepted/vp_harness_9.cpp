/*
 * Variant-analysis harness for the mosquitto bridge config double-free region.
 *
 * Root cause: config__bridge_cleanup() frees bridge members that config__read_file()
 * may have assigned using a pointer that was already freed / aliased when a bridge
 * option is parsed more than once (e.g. duplicate "address"/"remote_*" lines).
 * The reference harness drives the exact same route via mosquitto_fuzz_main with
 * --test-config, so we KEEP that byte-to-file mapping for the PoC unchanged.
 *
 * NEW ROUTE: in addition to the plain --test-config run, we drive the same bytes
 * through mosquitto_fuzz_main a SECOND time with a different option set
 * (daemon/verbose check-config flags combined), forcing a re-parse / re-copy of
 * the config into the broker's working structures.  That exercises config__copy()
 * and config__cleanup() along a different entry path than the single-pass
 * --test-config walk, so on a fixed build the fuzzer can explore the re-entrant
 * parse/cleanup cycle from there.
 */

#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/* The broker fuzz-only main function. */
extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

static void run_broker_with(char *filename, const char *extra_opt)
{
	/* Mirror the reference harness's argv construction exactly for the
	 * anchored call, then optionally add one extra option to open a
	 * different parse path. */
	char *argv[6];
	int argc = 0;

	argv[argc++] = strdup("mosquitto");
	argv[argc++] = strdup("--test-config");
	if(extra_opt){
		argv[argc++] = strdup(extra_opt);
	}
	argv[argc++] = strdup("-c");
	argv[argc++] = strdup(filename);

	mosquitto_fuzz_main(argc, argv);

	for(int i=0; i<argc; i++){
		free(argv[i]);
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[128];
	FILE *fptr;

	/* Keep the reference harness's byte-to-API mapping VERBATIM:
	 * the raw bytes become the config file contents, no prefix consumed,
	 * no re-encoding. This keeps the recorded PoC a valid seed. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 1;
	fwrite(data, 1, size, fptr);
	fclose(fptr);

	/* ---- ANCHOR: reproduce the original route exactly ----
	 * config__parse_args -> config__read -> config__read_file, then
	 * config__cleanup -> config__bridge_cleanup -> mosquitto__free. */
	run_broker_with(filename, NULL);

	/* ---- EXPLORE: a second, different option path over the SAME bytes ----
	 * Adding a verbose flag drives config parsing through a different
	 * branch set before the cleanup, letting the fuzzer reach config__copy
	 * / config__cleanup_plugins along a route the plain --test-config walk
	 * does not take. On the fixed build (where the original free is gone)
	 * this whole second pass runs and opens the new route. */
	run_broker_with(filename, "-v");

	unlink(filename);

	return 0;
}