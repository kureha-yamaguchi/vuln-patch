#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Broker check of config only. This harness opens a NEW route into the
 * config__read_file_core / config__cleanup / config__bridge_cleanup region
 * by driving the SAME fuzzed config bytes through the full parse+cleanup
 * cycle more than once (re-entrant use of mosquitto_fuzz_main). Each call
 * independently allocates and then frees bridge addresses, exercising the
 * touched allocation/ownership path again from a fresh state. An oracle
 * asserts that the test-config parse is deterministic across identical
 * input: any correct implementation that fully owns and cleans up its
 * allocations must return the same result on a byte-identical config.
 */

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[128];
	FILE *fptr;

	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());

	/* Write the fuzzed bytes verbatim as the config file (same mapping as
	 * the reference harness, so the recorded PoC remains a valid seed). */
	fptr = fopen(filename, "wb");
	if(!fptr) return 1;
	if(size){
		fwrite(data, 1, size, fptr);
	}
	fclose(fptr);

	/* First parse+cleanup cycle: anchors on the known allocation/free path
	 * inside config__read_file_core -> config__cleanup -> config__bridge_cleanup. */
	int rc1 = run_broker(filename);

	/* Second parse+cleanup cycle over the exact same bytes. On the fixed
	 * build (where the original double/invalid free is gone) this whole
	 * harness runs, re-entering the touched region a second time from a
	 * fresh state and letting the fuzzer explore re-entrant behaviour. */
	int rc2 = run_broker(filename);

	/* Oracle: idempotence of the test-config parse. A byte-identical config
	 * processed twice must yield the same verdict. A mismatch means the
	 * first run corrupted or leaked shared/static state (e.g. ownership of
	 * bridge addresses mishandled), which no sanitizer necessarily flags. */
	if(rc1 != rc2){
		fprintf(stderr,
			"[oracle:config-parse-nondeterministic] "
			"test-config returned %d then %d for identical input\n",
			rc1, rc2);
		std::abort();
	}

	unlink(filename);

	return 0;
}