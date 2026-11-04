#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Broker check of config only. This harness opens a different route into the
 * config read/cleanup region: it invokes the config parser re-entrantly on the
 * SAME fuzzed input (two back-to-back --test-config runs) plus once with an
 * extra reload-style second config path, stressing the bridge address
 * allocation/cleanup lifetime across repeated parses rather than a single run.
 */

extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

static void run_broker_once(const char *filename)
{
	char *argv[4];
	int argc = 4;

	argv[0] = strdup("mosquitto");
	argv[1] = strdup("--test-config");
	argv[2] = strdup("-c");
	argv[3] = strdup(filename);

	if(argv[0] && argv[1] && argv[2] && argv[3]){
		mosquitto_fuzz_main(argc, argv);
	}

	for(int i=0; i<argc; i++){
		free(argv[i]);
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[128];
	char filename2[128];
	FILE *fptr;

	/* Primary config file: raw fuzz bytes, identical mapping to reference. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d_a.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 1;
	fwrite(data, 1, size, fptr);
	fclose(fptr);

	/*
	 * NEW ROUTE: re-entrant parse of the same input.
	 *
	 * The first run parses the config (allocating bridge addresses via
	 * config__read_file_core) and then tears it down through config__cleanup
	 * -> config__bridge_cleanup -> mosquitto__free. The second, immediate
	 * re-run drives the same allocation/cleanup region again from a fresh
	 * process-global config state. A sibling lifetime bug (stale pointer
	 * reuse, double-free, or incomplete reset of bridge->address_count /
	 * bridge->addresses across parses) that the single-run harness cannot
	 * observe would surface on this repeated traversal.
	 */
	run_broker_once(filename);
	run_broker_once(filename);

	/*
	 * Third route variation: build a second config file by appending the fuzz
	 * payload to itself, doubling any 'connection'/'address' blocks. This can
	 * push address_count higher and grow the addresses[] array through the
	 * realloc path in config__read_file_core, exercising the cleanup loop over
	 * more than one address entry.
	 */
	snprintf(filename2, sizeof(filename2), "/tmp/mosquitto_%d_b.conf", getpid());
	fptr = fopen(filename2, "wb");
	if(fptr){
		fwrite(data, 1, size, fptr);
		fputc('\n', fptr);
		fwrite(data, 1, size, fptr);
		fclose(fptr);
		run_broker_once(filename2);
		unlink(filename2);
	}

	unlink(filename);

	return 0;
}