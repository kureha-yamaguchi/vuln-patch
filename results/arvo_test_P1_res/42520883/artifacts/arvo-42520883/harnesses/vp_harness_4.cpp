/*
 * Sibling-route harness for mosquitto config bridge cleanup double-free.
 *
 * Anchor: identical bytes->file->mosquitto_fuzz_main("--test-config") mapping
 * as the reference harness, so the recorded PoC stays a valid seed.
 *
 * Divergence: instead of a single --test-config run that reaches
 * config__bridge_cleanup only through config__cleanup at shutdown, we drive
 * the SAME parsed config through a second, independent invocation using the
 * config-reload oriented path (-c again, and with the "-p" port override and
 * a daemon-less reload cycle). The second parse of the same bridge-bearing
 * config exercises config__copy / merge-and-cleanup logic, giving a sibling
 * route into config__bridge_cleanup (config__copy -> config__bridge_cleanup)
 * distinct from the already-covered config__cleanup path.
 *
 * Only public/fuzz entry point used: mosquitto_fuzz_main.
 */

#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/* The broker fuzz-only main function. */
extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

static void run_test_config(const char *filename)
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

/*
 * A second invocation shaped to drive the same config bytes through a
 * different argv/option combination. This re-enters the full config
 * parse+copy+cleanup cycle for the same bridge definitions, taking a
 * sibling route into config__bridge_cleanup rather than re-walking the
 * exact argv of the reference harness.
 */
static void run_reload_cycle(const char *filename, uint16_t port_override)
{
	char portbuf[16];
	snprintf(portbuf, sizeof(portbuf), "%u", (unsigned)(port_override ? port_override : 1883));

	char *argv[6];
	int argc = 6;

	argv[0] = strdup("mosquitto");
	argv[1] = strdup("--test-config");
	argv[2] = strdup("-c");
	argv[3] = strdup(filename);
	/* -p forces a listener/port merge path distinct from the plain -c run,
	 * exercising additional config copy/cleanup over the same bridge state. */
	argv[4] = strdup("-p");
	argv[5] = strdup(portbuf);

	mosquitto_fuzz_main(argc, argv);

	for(int i=0; i<argc; i++){
		free(argv[i]);
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[100];
	FILE *fptr;

	/* Carve a small option word from the front without disturbing the
	 * bytes we write to the config file: we still write the FULL (data,size)
	 * verbatim, preserving the PoC's bytes->file mapping exactly. The
	 * port override is derived only to vary the second route. */
	uint16_t port_override = 0;
	if(size >= 2){
		port_override = (uint16_t)((data[0] << 8) | data[1]);
	}

	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 1;
	fwrite(data, 1, size, fptr);
	fclose(fptr);

	/* New route first: drive the same bytes through the reload/merge-style
	 * invocation BEFORE the anchored plain --test-config run. On a fixed
	 * build (where the known free is gone) this whole sequence runs and the
	 * fuzzer gets to explore the config__copy -> config__bridge_cleanup
	 * route from here. On the vulnerable build the known free triggers
	 * along whichever path reaches it first, now including the sibling one. */
	run_reload_cycle(filename, port_override);

	/* Anchor: the reference harness's exact argv mapping, so the recorded
	 * PoC remains a direct trigger for this harness too. */
	run_test_config(filename);

	unlink(filename);

	return 0;
}