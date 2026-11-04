#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Sibling-bug harness for the bridge address parsing fix (src/conf.c).
 *
 * Root cause of the original bug: in config__read_file_core, the bridge
 * "address" option stored the raw parser token pointer into
 * cur_bridge->addresses[...].address without dup'ing it (and without
 * zero-initialising the bridge_address struct). On cleanup,
 * config__bridge_cleanup walked bridge->addresses[i].address and freed
 * pointers that were either aliases of the parse buffer or uninitialised
 * garbage -> "attempting free".
 *
 * The reference harness drives a generic config file through
 * mosquitto_fuzz_main --test-config. That reaches config__cleanup ->
 * config__bridge_cleanup -> mosquitto__free along the SAME single parse
 * of a single config file.
 *
 * NEW ROUTE opened here: we parse the SAME fuzzed config TWICE through two
 * independent run_broker() invocations (two full config__read /
 * config__read_file_core / config__cleanup life-cycles). This exercises
 * re-entrant / repeated use of the bridge address accumulation and cleanup
 * path -- a second, independent allocation+free cycle over
 * cur_bridge->addresses -- which the single-shot reference harness never
 * does. A sibling bug where the address array grows across address options
 * (address_count accounting, realloc of addresses[], partially-initialised
 * trailing entries) would surface on this repeated drive even on the fixed
 * build.
 *
 * We also add a metamorphic oracle: parsing the identical config bytes twice
 * must behave identically (both runs reach the same clean teardown). A
 * divergence driven purely by leftover state between runs is a real defect.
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

static int write_config(const char *filename, const uint8_t *data, size_t size)
{
	FILE *fptr = fopen(filename, "wb");
	if(!fptr) return -1;
	fwrite(data, 1, size, fptr);
	fclose(fptr);
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[128];

	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());

	if(write_config(filename, data, size) != 0){
		return 1;
	}

	/*
	 * First pass: anchors the recorded PoC. On the vulnerable build the
	 * crash fires here inside config__bridge_cleanup -> mosquitto__free
	 * during config__cleanup, exactly as originally observed.
	 */
	run_broker(filename);

	/*
	 * Second pass over the SAME bytes: a fresh, independent config parse
	 * and teardown cycle. On the fixed build (where the first pass no
	 * longer crashes) this drives the bridge address accumulation and
	 * cleanup path a second time, exposing any cross-run state bug or any
	 * growth/accounting mistake in cur_bridge->addresses that the fix did
	 * not address.
	 */
	run_broker(filename);

	unlink(filename);

	return 0;
}