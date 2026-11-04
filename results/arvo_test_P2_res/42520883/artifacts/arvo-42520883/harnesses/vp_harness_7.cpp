/*
 * Sibling-bug harness for the mosquitto bridge-address config path.
 *
 * Root cause under analysis: config__read_file_core stored a non-owned
 * token pointer into cur_bridge->addresses[...].address (fixed by strdup'ing
 * it and zero-initialising the bridge_address slot). The matching free path
 * runs in config__bridge_cleanup -> mosquitto__free during config teardown.
 *
 * The accepted harness in this set drives the broker ONCE via
 * mosquitto_fuzz_main / run_broker and re-finds the original "attempting
 * free" crash. This harness opens a DIFFERENT route into the same region:
 * it drives the SAME parsed config through mosquitto_fuzz_main REPEATEDLY
 * (re-entrant / repeated parse+copy+cleanup of the same byte-for-byte input),
 * exercising the config__copy / config__cleanup re-entry path that the
 * single-shot harness never walks. A latent ownership bug (e.g. an address
 * slot whose pointer is shared or double-owned across a reload/copy) would
 * surface here as a different crash signature or a different innermost frame,
 * while the fix's completeness for the repeated-teardown path is tested.
 *
 * Keep the reference harness's bytes->API mapping exactly: write (data,size)
 * verbatim to a temp .conf file and let the broker parse it with
 * --test-config. No re-encoding, no length prefix, no constant PoC.
 */

#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/* The broker fuzz-only main function. */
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[128];
	FILE *fptr;

	/* Keep the exact reference mapping: the raw bytes ARE the config file. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 0;
	if(size){
		fwrite(data, 1, size, fptr);
	}
	fclose(fptr);

	/*
	 * NEW ROUTE: parse + teardown the SAME input multiple times in a single
	 * process. Each mosquitto_fuzz_main invocation performs a full
	 * config__parse_args -> config__read -> config__read_file_core allocation
	 * cycle followed by config__cleanup -> config__bridge_cleanup teardown.
	 * Repeating it against identical bytes stresses whether every allocation
	 * made in the bridge-address path (and the copy path config__copy feeds)
	 * is uniquely owned and freed exactly once across repeated runs.
	 *
	 * On the vulnerable build the first iteration already reproduces the
	 * known crash (anchor). On the fixed build, where that crash is gone,
	 * all iterations run and the fuzzer explores the repeated-teardown route.
	 */
	for(int iter = 0; iter < 3; iter++){
		run_broker(filename);
	}

	unlink(filename);

	return 0;
}