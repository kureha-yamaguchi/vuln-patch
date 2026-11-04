#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Root-cause probe for the config bridge cleanup double-free.
 *
 * The original crash reaches config__cleanup -> config__bridge_cleanup ->
 * mosquitto__free with a bridge member that was already freed (or freed with
 * an inconsistent address_count / addresses pairing) during config read.
 *
 * The reference harness runs mosquitto_fuzz_main exactly once with
 * --test-config. This harness instead drives the SAME parsed bytes through
 * the config lifecycle REPEATEDLY and in DIFFERENT argv modes, so that the
 * parse/cleanup region is re-entered. If any per-run state (bridge tables,
 * allocation counters) leaks across invocations, the second cleanup will
 * free a member whose ownership the first run already relinquished -- the
 * same root cause (inconsistent free bookkeeping in config__bridge_cleanup)
 * but a sibling path the single-shot harness never walks.
 *
 * Metamorphic oracle: parsing the identical config file twice must produce
 * the identical test-config return code. A difference means per-run state
 * bled across the cleanup boundary, which is itself evidence of the bug the
 * reported crash is a symptom of.
 */

/* The broker fuzz-only main function (public fuzz entry point). */
extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

static int run_test_config(const char *filename)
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

static int run_load_config(const char *filename)
{
	/* Same config file, but without --test-config: this exercises a
	 * different argv/option path through config__parse_args into the same
	 * config read + cleanup region. */
	char *argv[3];
	int argc = 3;

	argv[0] = strdup("mosquitto");
	argv[1] = strdup("-c");
	argv[2] = strdup(filename);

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

	/* Keep the reference harness's bytes-to-API mapping verbatim:
	 * the fuzz input IS the config file, written out raw, no re-encoding. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 0;
	if(size){
		fwrite(data, 1, size, fptr);
	}
	fclose(fptr);

	/* First pass: anchored route -- this is where the recorded PoC trips
	 * the known crash on the vulnerable build (config read -> cleanup). */
	int rc1 = run_test_config(filename);

	/* Second pass on the identical bytes: re-enter the parse/cleanup region.
	 * On a fixed build this runs; on the vulnerable build we usually never
	 * get here because pass 1 already aborted, which is fine -- the point is
	 * that on the FIXED build this new route (repeated config lifecycle) is
	 * explored, and the fuzzer mutates from the PoC seed through it. */
	int rc2 = run_test_config(filename);

	/* Metamorphic check: identical input, identical mode, identical file ->
	 * identical validation verdict. A divergence means cross-run state
	 * leaked across config__cleanup, the same class of bookkeeping error
	 * that makes config__bridge_cleanup free the wrong thing. */
	if(rc1 != rc2){
		fprintf(stderr,
			"[oracle:config-reparse-nondeterministic] test-config "
			"returned %d then %d for identical input (%zu bytes)\n",
			rc1, rc2, size);
		std::abort();
	}

	/* Third pass through a DIFFERENT option path (config load, no
	 * --test-config) to drive the same parsed bytes into the region via a
	 * sibling argv route the reference harness never takes. */
	(void)run_load_config(filename);

	unlink(filename);

	return 0;
}