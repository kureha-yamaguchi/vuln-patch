#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Broker check of config only. The region of interest is config__cleanup /
 * config__bridge_cleanup reached from mosquitto_fuzz_main() --test-config.
 *
 * New route vs. the reference harness: instead of a single parse+cleanup
 * invocation, drive the SAME bytes through mosquitto_fuzz_main() repeatedly
 * (re-entrant full parse/cleanup cycles). On the vulnerable build the first
 * invocation still trips the known free-time bug; on a fixed build the whole
 * harness runs and the fuzzer explores repeated/re-entrant config teardown,
 * which can expose sibling over-free / double-free paths in the bridge and
 * listener cleanup that a single-shot harness never reaches.
 */

/* The broker fuzz-only main function. */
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

	/* Same bytes-to-API mapping as the reference harness: the raw fuzz
	 * bytes ARE the mosquitto config file, no re-encoding, no length prefix. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", (int)getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 1;
	if(size){
		fwrite(data, 1, size, fptr);
	}
	fclose(fptr);

	/* Route 1: the anchor. Full parse -> config__cleanup -> config__bridge_cleanup.
	 * On the vulnerable build the known free crash happens here. */
	int rc1 = run_broker(filename);

	/* Route 2 (new): re-parse and re-tear-down the identical config from scratch.
	 * This exercises the cleanup region a second time against fresh allocations,
	 * stressing any state that is global or carried across invocations
	 * (plugin registries, retained-config side effects) and giving the fuzzer a
	 * re-entrant path into config__cleanup / config__bridge_cleanup to mutate. */
	int rc2 = run_broker(filename);

	/* Oracle: a pure config syntax check is deterministic. Parsing the exact
	 * same file twice must yield the same accept/reject verdict. If it does
	 * not, state leaked between invocations (a cleanup that freed too much or
	 * left a dangling pointer influencing the next parse) -- the same class of
	 * bug as the reported free-time defect, surfaced without a sanitizer trap. */
	if((rc1 == 0) != (rc2 == 0)){
		fprintf(stderr,
			"[oracle:config-reparse-stability] identical config gave "
			"different verdicts across invocations: rc1=%d rc2=%d\n",
			rc1, rc2);
		std::abort();
	}

	unlink(filename);
	return 0;
}