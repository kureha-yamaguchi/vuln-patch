#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Sibling-bug probe for the bridge-address config parsing fix in
 * config__read_file_core(). Root cause: pointers into the shared config
 * parse buffer (or otherwise non-owned / duplicated strings) being stored
 * into struct mosquitto__bridge members and later freed by
 * config__bridge_cleanup() -> mosquitto__free().
 *
 * New route vs the reference harness: we invoke the broker config loader
 * RE-ENTRANTLY (twice, back to back, on the same bytes). The reference
 * harness runs config__parse_args / config__read_file_core / config__cleanup
 * exactly once; running it twice drives the parse->cleanup->parse->cleanup
 * cycle, exercising re-initialisation of bridge state and a second pass
 * through config__bridge_cleanup after a fresh allocation set, a path no
 * accepted harness reaches. The PoC seed still reproduces on the vulnerable
 * build at the anchored call; on the fixed build the whole cycle runs and
 * the fuzzer explores multiple-address / multiple-bridge variants.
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
	FILE *fptr;

	/* Keep the reference harness's bytes-to-API mapping intact: the raw
	 * fuzz bytes become the config file contents verbatim, so the recorded
	 * PoC remains a valid seed. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 0;
	if(size){
		fwrite(data, 1, size, fptr);
	}
	fclose(fptr);

	/* First pass: anchors the known crash site on the vulnerable build. */
	run_broker(filename);

	/* Second pass (new route): re-entrant parse+cleanup on the fixed build.
	 * Re-runs config__read_file_core / config__bridge_cleanup against a
	 * freshly allocated config, catching any address/pointer-ownership flaw
	 * the fix did not generalise to repeated loads or to additional address
	 * lines that the fuzzer's mutations will produce. */
	run_broker(filename);

	unlink(filename);

	return 0;
}