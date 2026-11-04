#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Broker config-cleanup variant analysis.
 *
 * Root cause under test: config__cleanup / config__bridge_cleanup free
 * bridge-related memory that config__read_file allocated; a mismatch between
 * what the parser allocates (counts, pointer arrays) and what cleanup frees
 * leads to an invalid free. We keep the reference harness's exact bytes->file
 * mapping (so the recorded PoC remains a valid seed), but open a NEW ROUTE:
 * we drive the SAME parsed config through mosquitto_fuzz_main more than once
 * and through a different option set, so the parse+cleanup region is entered
 * re-entrantly / with different argv paths that the single-shot reference
 * harness never exercises.
 */

/* The broker fuzz-only main function. */
extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

static void run_broker_argv(char *filename, const char *extra)
{
	/* argv layout mirrors the reference harness, with room for one
	 * additional option to steer a different config/option path. */
	char *argv[5];
	int argc;

	argv[0] = strdup("mosquitto");
	argv[1] = strdup("--test-config");
	argv[2] = strdup("-c");
	argv[3] = strdup(filename);

	if(extra){
		argv[4] = strdup(extra);
		argc = 5;
	}else{
		argv[4] = NULL;
		argc = 4;
	}

	mosquitto_fuzz_main(argc, argv);

	for(int i=0; i<argc; i++){
		free(argv[i]);
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[100];
	FILE *fptr;

	/* Same bytes->file mapping as the reference harness: the raw input
	 * bytes ARE the config file, no re-encoding, no length prefix. This
	 * keeps the recorded 186-byte PoC a valid seed. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 1;
	fwrite(data, 1, size, fptr);
	fclose(fptr);

	/*
	 * NEW ROUTE 1: drive the same config through the parse+cleanup region
	 * with a different option path. "-v" (verbose) exercises a different
	 * branch of config__parse_args before config__read / config__cleanup,
	 * so the bridge-cleanup region is reached via an argv path the
	 * reference harness does not take.
	 */
	run_broker_argv(filename, "-v");

	/*
	 * NEW ROUTE 2: re-entrant parse of the SAME config. config__cleanup
	 * (and config__bridge_cleanup) runs once per mosquitto_fuzz_main call;
	 * running it again re-allocates and re-frees the same bridge
	 * structures. If any state (counts, static-ish globals, plugin
	 * registration) survives between runs, the second cleanup pass can
	 * free memory the first run already touched -- a sibling of the
	 * original double-free, reached without replaying the known PoC
	 * unchanged.
	 */
	run_broker_argv(filename, NULL);

	unlink(filename);

	return 0;
}