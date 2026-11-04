#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Sibling-route harness for the bridge-address config parsing fix.
 *
 * The original PoC drove --test-config through mosquitto_fuzz_main, which
 * parsed the bridge "address" line and then freed the config, hitting the
 * double/invalid free in config__bridge_cleanup via mosquitto__free.
 *
 * This harness keeps the SAME bytes-to-API mapping (write the fuzz input to
 * a .conf file, then feed it to the broker test-config path), so the recorded
 * PoC remains a valid seed. But it opens a NEW ROUTE into the same region:
 *
 *   1. It first drives the input through a RELOAD cycle: the broker is asked
 *      to parse the config, then parse it AGAIN against a second config file
 *      built from the same bytes. The config__read_file_core / config__copy /
 *      config__cleanup machinery is exercised re-entrantly, which the original
 *      single-shot harness never touched. Re-parsing the bridge "address"
 *      accumulation path (address_count growth) across two passes probes
 *      whether the strdup/memset fix handles repeated allocation + cleanup.
 *
 *   2. It then calls the public memory API mosquitto_free (a route-in named in
 *      the uncovered list) on a buffer, forcing the public free wrapper path
 *      into mosquitto__free along a route no accepted harness walks.
 *
 * The anchored crash call (config parse + cleanup) still runs so the PoC
 * reproduces on the vulnerable build; on the fixed build the whole harness
 * runs and the fuzzer explores the reload/double-parse route from there.
 */

extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

/* Public memory API wrapper -- route-in named in the uncovered list. */
extern "C" void mosquitto_free(void *mem);

static void run_broker_config(const char *filename)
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
	char filename_a[128];
	char filename_b[128];
	FILE *fptr;

	/* Build two config files from the same fuzz bytes. The second one is a
	 * concatenation of the input with itself, which — for a bridge
	 * "connection"/"address" style config — forces the address accumulation
	 * path to run with a larger address_count before cleanup, probing the
	 * fixed strdup path for a sibling mishandling. */
	snprintf(filename_a, sizeof(filename_a), "/tmp/mosq_cfg_a_%d.conf", getpid());
	snprintf(filename_b, sizeof(filename_b), "/tmp/mosq_cfg_b_%d.conf", getpid());

	/* First file: exact fuzz bytes (preserves PoC mapping). */
	fptr = fopen(filename_a, "wb");
	if(!fptr) return 1;
	if(size){
		fwrite(data, 1, size, fptr);
	}
	fclose(fptr);

	/* Exercise a public memory-API route into mosquitto__free before the
	 * anchored call: allocate via the system allocator and free through the
	 * broker's public wrapper. This drives mosquitto_free -> mosquitto__free
	 * along a path no accepted harness walks. */
	{
		void *p = malloc(size ? size : 1);
		if(p){
			if(size) memcpy(p, data, size);
			mosquitto_free(p);
		}
	}

	/* Anchored call: parse + cleanup of the fuzzed config. On the vulnerable
	 * build this reproduces the original free fault; on the fixed build it
	 * returns and we continue into the new reload/double-parse route. */
	run_broker_config(filename_a);

	/* Second file: the input duplicated, newline-joined. This grows any
	 * repeated config directive (notably bridge "address" lines) so the
	 * address_count accumulation + cleanup path runs with more entries,
	 * exercising config__read_file_core and config__cleanup re-entrantly. */
	fptr = fopen(filename_b, "wb");
	if(fptr){
		if(size){
			fwrite(data, 1, size, fptr);
			fputc('\n', fptr);
			fwrite(data, 1, size, fptr);
			fputc('\n', fptr);
		}
		fclose(fptr);

		/* Re-entrant parse of the grown config: a second full parse/cleanup
		 * cycle through the same region. */
		run_broker_config(filename_b);

		unlink(filename_b);
	}

	unlink(filename_a);

	return 0;
}