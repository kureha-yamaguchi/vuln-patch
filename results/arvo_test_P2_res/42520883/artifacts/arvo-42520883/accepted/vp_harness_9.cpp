#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * New route: drive mosquitto_fuzz_main through a DIFFERENT argument path than
 * the reference harness (which uses "--test-config").  Here we exercise the
 * config load via "-c <file>" together with "-p 0" (port override) which forces
 * config__parse_args down a different option branch before config__read_file_core
 * parses the bridge "address" tokens.  We also run the parse twice over the same
 * mutated config so the bridge-address realloc / cleanup cycle is re-entered,
 * stressing config__cleanup -> config__bridge_cleanup -> mosquitto__free along a
 * path the single-shot --test-config harness never walks.
 */

extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

static void run_broker_alt(char *filename)
{
	/* mosquitto <conf> -p 0  : loads the config as the positional config file
	 * argument with an explicit port override, a distinct argv-parsing route. */
	char *argv[5];
	int argc = 5;

	argv[0] = strdup("mosquitto");
	argv[1] = strdup("-c");
	argv[2] = strdup(filename);
	argv[3] = strdup("-p");
	argv[4] = strdup("0");

	mosquitto_fuzz_main(argc, argv);

	for(int i=0; i<argc; i++){
		free(argv[i]);
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[128];
	FILE *fptr;

	/* Keep the SAME bytes-to-file mapping as the reference harness so the
	 * recorded PoC remains a valid seed. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_alt_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 0;
	fwrite(data, 1, size, fptr);
	fclose(fptr);

	/* Drive the alternate (non --test-config) argument route first.  This
	 * re-parses the config and runs the full config__cleanup teardown through
	 * a different entry path into the region. */
	run_broker_alt(filename);

	/* Re-entrant second pass over the identical config, re-exercising the
	 * bridge address allocation and the subsequent config__bridge_cleanup
	 * free loop a second time within one input. */
	run_broker_alt(filename);

	unlink(filename);

	return 0;
}