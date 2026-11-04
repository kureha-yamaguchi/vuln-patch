#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * New route into config__read_file_core / config__cleanup / config__bridge_cleanup:
 * the reference harness parses a config exactly once and (on the vulnerable build)
 * dies in the first config__cleanup, so nothing after it ever runs. Here we drive
 * the SAME fuzzed bytes through mosquitto_fuzz_main repeatedly within a single
 * input. On the fixed build, where the first parse no longer crashes, the broker's
 * config parse + cleanup (config__read_file_core allocating the bridge address
 * array, config__bridge_cleanup freeing it, config__cleanup tearing it down) is
 * exercised re-entrantly against persistent global state. This probes whether the
 * fix generalises to repeated parse/cleanup cycles of the same bridge config —
 * a path the single-shot reference harness never reaches.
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[128];
	FILE *fptr;

	/*
	 * Keep the reference harness's bytes-to-API mapping exactly: the whole input
	 * is written verbatim as the config file, no length prefix, no re-encoding.
	 * This keeps the recorded PoC a valid seed.
	 */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 0;
	fwrite(data, 1, size, fptr);
	fclose(fptr);

	/*
	 * Anchor: first parse+cleanup reproduces the known path on the vulnerable
	 * build. On the fixed build this returns cleanly, so we re-drive the same
	 * config through the parser again — exercising config__read_file_core's
	 * bridge-address allocation and the subsequent config__bridge_cleanup /
	 * config__cleanup teardown a second time against already-mutated global
	 * broker state. A second iteration stresses the lifetime of the newly
	 * strdup'd address pointers under repeated alloc/free.
	 */
	run_broker(filename);
	run_broker(filename);

	unlink(filename);

	return 0;
}