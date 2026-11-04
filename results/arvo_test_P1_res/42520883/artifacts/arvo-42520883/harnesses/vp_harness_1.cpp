/*
 * Sibling-bug harness for the bridge/config cleanup double-free root cause.
 *
 * Root cause: config__read_file (src/conf.c:2501) frees some config-owned
 * string (bridge or listener related) during parsing / error handling, but
 * leaves the owning pointer in the struct non-NULL. Later, config__cleanup ->
 * config__bridge_cleanup walks the same struct and frees it again via
 * mosquitto__free (lib/memory_mosq.c:80) -> attempting free of an already
 * freed block.
 *
 * The reference target drives a single config file through mosquitto_fuzz_main
 * with --test-config, which parses the config and then always calls
 * config__cleanup. We keep that exact bytes->file->argv mapping so the recorded
 * PoC remains a valid seed, and then EXPLORE the same region by:
 *   - running the same parsed config a second time (re-entrant parse+cleanup),
 *     exercising config__copy / repeated cleanup paths; and
 *   - letting the fuzzer mutate the config text to reach other bridge/listener
 *     free-then-leave-dangling paths inside config__read_file.
 *
 * We only use the project's fuzz-only public entry point mosquitto_fuzz_main,
 * exactly as the reference harness declares it.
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

	/* Anchor: same bytes-to-file mapping as the reference harness so the
	 * recorded PoC is a valid seed (no length prefix, no re-encoding). */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 0;
	if(size){
		fwrite(data, 1, size, fptr);
	}
	fclose(fptr);

	/* Direct route: parse + test-config + config__cleanup. This is the path
	 * the original PoC crashed on (config__read_file leaves a dangling bridge
	 * pointer that config__bridge_cleanup double-frees). */
	run_broker(filename);

	/* Explore: re-run the same config file through a fresh fuzz_main instance.
	 * Each invocation performs a full parse (config__read_file) and a full
	 * config__cleanup / config__bridge_cleanup pass on its own config struct.
	 * A second pass over identical parser state exercises the same
	 * free-then-leave-dangling region again and surfaces siblings where the
	 * dangling pointer only manifests on particular re-entrant orderings. */
	run_broker(filename);

	unlink(filename);

	return 0;
}