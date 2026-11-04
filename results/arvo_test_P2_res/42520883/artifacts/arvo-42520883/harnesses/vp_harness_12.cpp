/*
 * Sibling-route harness for the bridge-address config bug.
 *
 * Root cause: config__read_file_core populated
 * cur_bridge->addresses[N].address with a non-owned / uninitialised
 * pointer, which config__bridge_cleanup later frees via mosquitto__free.
 * The fix now strdup()s the token and zeroes the struct. A sibling bug
 * can still live in the SAME region if a *second* pass over the config
 * (reload / re-read) re-enters config__read_file_core with bridge state
 * that is cleaned up by config__cleanup -> config__bridge_cleanup again.
 *
 * NEW ROUTE vs the accepted set:
 *   - The accepted harnesses drive mosquitto_fuzz_main once with
 *     --test-config. This harness instead exercises the RELOAD path by
 *     running mosquitto_fuzz_main TWICE against the same config file in a
 *     single process, so a second config__read -> config__read_file_core
 *     parse runs against freshly-allocated-then-cleaned config state.
 *     That drives config__read_file_core / config__cleanup /
 *     config__bridge_cleanup on a repeated/re-entrant parse — a call
 *     sequence no accepted harness makes.
 *   - It also adds a metamorphic oracle: parsing the same byte stream
 *     twice must yield the same accept/reject verdict. A fix that leaves
 *     torn bridge-address state behind between parses would show up as a
 *     divergent verdict even if ASan does not fire.
 *
 * Bytes-to-API mapping is kept identical to the reference harness: the
 * raw fuzz input is written verbatim to a temp .conf file and handed to
 * the broker's --test-config path, so the recorded PoC remains a valid
 * seed.
 */

#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/* The broker fuzz-only main function. */
extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

static int run_broker_once(const char *filename)
{
	char *argv[4];
	int argc = 4;
	int rc;

	argv[0] = strdup("mosquitto");
	argv[1] = strdup("--test-config");
	argv[2] = strdup("-c");
	argv[3] = strdup(filename);

	rc = mosquitto_fuzz_main(argc, argv);

	for(int i=0; i<argc; i++){
		free(argv[i]);
	}
	return rc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[100];
	FILE *fptr;

	/* Same byte-to-file mapping as the reference harness: the PoC stays a
	 * valid seed because the config file content is exactly (data, size). */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 0;
	if(size){
		fwrite(data, 1, size, fptr);
	}
	fclose(fptr);

	/*
	 * First parse: builds config (incl. bridge addresses) and tears it
	 * down via config__cleanup -> config__bridge_cleanup -> mosquitto__free.
	 */
	int rc1 = run_broker_once(filename);

	/*
	 * Second parse of the IDENTICAL file in the same process. This drives
	 * config__read_file_core / config__cleanup / config__bridge_cleanup
	 * again on fresh config state — the re-entrant / repeated-parse route
	 * no accepted harness exercises. If the fix left ownership of
	 * bridge->addresses[i].address in an inconsistent state that only the
	 * second cleanup trips over, this is where it surfaces.
	 */
	int rc2 = run_broker_once(filename);

	/*
	 * Metamorphic oracle: parsing the same bytes twice (no intervening
	 * modification of the file) must produce the same verdict. Any correct
	 * config parser is deterministic over identical input. A divergence
	 * means the first parse mutated shared/global state (e.g. a dangling
	 * bridge-address pointer reused or a leaked allocation changing a
	 * later code path) — a sibling of the original bug that a symptom-only
	 * fix could leave behind without ASan firing.
	 */
	if((rc1 == 0) != (rc2 == 0)){
		fprintf(stderr,
			"[oracle:config-reparse-determinism] same config parsed twice "
			"gave different verdicts: first=%d second=%d\n", rc1, rc2);
		std::abort();
	}

	unlink(filename);

	return 0;
}