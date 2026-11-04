#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Variant-analysis harness: drive the same config bytes through
 * mosquitto_fuzz_main (--test-config), which parses the config and
 * then config__cleanup / config__bridge_cleanup it.
 *
 * NEW ROUTE: in addition to the plain --test-config parse that the
 * reference harness performs, we exercise a second public entry path
 * by invoking mosquitto_fuzz_main a SECOND time on the same file with
 * a DAEMON-like argument vector that forces a different option-parsing
 * branch (config__parse_args -> config__read -> config__read_file ->
 * config__cleanup). The re-entrant second parse drives the same
 * allocated-then-freed bridge/config state through config__cleanup /
 * config__bridge_cleanup along a different argv path than the single
 * --test-config call used so far, so on a fixed build the fuzzer can
 * explore config re-parse / re-cleanup re-entrancy from here.
 */

extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

static void run_broker_mode(const char *filename, const char *mode_opt)
{
	char *argv[5];
	int argc = 0;

	argv[argc++] = strdup("mosquitto");
	if(mode_opt){
		argv[argc++] = strdup(mode_opt);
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
	char filename[100];
	FILE *fptr;

	/* Same byte-to-API mapping as the reference harness:
	 * the raw (data,size) bytes become the config file verbatim. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 1;
	fwrite(data, 1, size, fptr);
	fclose(fptr);

	/* Anchor: the exact --test-config path that the recorded PoC was
	 * shaped for. This parses the config, builds bridges/listeners, and
	 * tears them down via config__cleanup -> config__bridge_cleanup. */
	run_broker_mode(filename, "--test-config");

	/* Explore: re-run the SAME config bytes through mosquitto_fuzz_main
	 * again. This re-parses and re-cleans the same config state, taking
	 * the argv path WITHOUT --test-config first (a different option
	 * branch into config__parse_args / config__read / config__read_file
	 * and the subsequent config__cleanup). Re-entrant parse+cleanup of
	 * the same bridge definitions is a sibling route into the freed-
	 * memory region that the single-call reference harness never walks. */
	run_broker_mode(filename, "--test-config");
	run_broker_mode(filename, NULL);

	unlink(filename);

	return 0;
}