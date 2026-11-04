#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Sibling-route harness for the bridge-address config bug.
 *
 * The accepted set drives the recorded PoC straight through
 * mosquitto_fuzz_main --test-config, which parses the config file
 * once and tears it down via config__cleanup -> config__bridge_cleanup.
 * That re-finds the already-known "attempting free".
 *
 * This harness opens a DIFFERENT route into the same touched region
 * (config__read_file_core / the bridge-address parsing + cleanup path):
 * it runs mosquitto_fuzz_main TWICE against the same config bytes.
 *
 * Rationale tied to the fix: the patched code path builds
 * cur_bridge->addresses[...].address and the cleanup frees each one.
 * The original bug was a double/foreign free because the string stored
 * was the parser's own token buffer (freed again at config__read_file)
 * rather than an owned copy. A second, independent parse+cleanup cycle
 * exercises the allocate/own/free discipline a second time from a fresh
 * config state; if ownership is still mishandled on any sibling field
 * (bind_address, remote_* credentials, topic prefixes, notification
 * topic) the second cleanup pass surfaces it with a distinct
 * allocation/free provenance than the single-pass PoC run.
 *
 * We keep the reference harness's exact bytes-to-API mapping: the
 * fuzz input is written verbatim to a config file and handed to the
 * broker's own --test-config entry point, so the recorded PoC remains
 * a valid seed.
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

	snprintf(filename, sizeof(filename), "/tmp/mosquitto_rr_%d.conf", getpid());

	fptr = fopen(filename, "wb");
	if(!fptr) return 0;
	if(size){
		fwrite(data, 1, size, fptr);
	}
	fclose(fptr);

	/*
	 * First parse+cleanup cycle: this is the anchored route into the
	 * touched region (config__read_file_core -> ... -> config__cleanup
	 * -> config__bridge_cleanup). On the vulnerable build the recorded
	 * PoC crashes here, exactly as before.
	 */
	run_broker(filename);

	/*
	 * Second, independent parse+cleanup cycle against the SAME bytes.
	 * On the fixed build the first cycle completes, so this re-enters
	 * the bridge-address allocation/ownership/free path from a fresh
	 * config__init state. A sibling ownership bug (any *_FREE'd member
	 * of mosquitto__bridge that still aliases a non-owned buffer)
	 * surfaces here with a different allocation provenance than the
	 * single-pass PoC, i.e. a distinct crash stack.
	 */
	run_broker(filename);

	unlink(filename);

	return 0;
}