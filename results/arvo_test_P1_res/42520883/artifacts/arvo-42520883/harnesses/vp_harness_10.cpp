#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Broker config check, driven through additional command-line option paths
 * of the fuzz-only main (port override, verbose) before the reference
 * "--test-config -c file" invocation. Both invocations parse the fuzzed config
 * file and tear it down via config__cleanup / config__bridge_cleanup. The
 * argv strings are released through the broker's public mosquitto_free(),
 * which routes into mosquitto__free.
 */

/* The broker fuzz-only main function. */
extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

/* Public broker memory API (BROKER_EXPORT, C linkage). */
extern "C" void mosquitto_free(void *mem);

static void release_argv(char **argv, int argc)
{
	for(int i=0; i<argc; i++){
		mosquitto_free(argv[i]);
		argv[i] = NULL;
	}
}

/* Variant route: same config file, but with a command line port override
 * (and optionally verbose), placed before -c so config__parse_args walks the
 * cmd-line listener path and then merges with the file's listeners/bridges. */
static void run_broker_variant(const char *filename, size_t size)
{
	char *argv[8];
	int argc = 0;
	char portbuf[16];

	unsigned port = 1024u + (unsigned)(size % 60000u);
	snprintf(portbuf, sizeof(portbuf), "%u", port);

	argv[argc++] = strdup("mosquitto");
	argv[argc++] = strdup("-p");
	argv[argc++] = strdup(portbuf);
	if(size & 1){
		argv[argc++] = strdup("-v");
	}
	argv[argc++] = strdup("-c");
	argv[argc++] = strdup(filename);
	argv[argc++] = strdup("--test-config");

	for(int i=0; i<argc; i++){
		if(!argv[i]){
			release_argv(argv, argc);
			return;
		}
	}

	mosquitto_fuzz_main(argc, argv);

	release_argv(argv, argc);
}

/* Reference route: identical argv layout to the project's own harness. */
static void run_broker(const char *filename)
{
	char *argv[4];
	int argc = 4;

	argv[0] = strdup("mosquitto");
	argv[1] = strdup("--test-config");
	argv[2] = strdup("-c");
	argv[3] = strdup(filename);

	for(int i=0; i<argc; i++){
		if(!argv[i]){
			release_argv(argv, argc);
			return;
		}
	}

	mosquitto_fuzz_main(argc, argv);

	release_argv(argv, argc);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[100];
	FILE *fptr;

	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 1;
	fwrite(data, 1, size, fptr);
	fclose(fptr);

	/* New route first: same bytes, different option path. */
	run_broker_variant(filename, size);

	/* Re-entrant second parse of the same file, reference argv layout. */
	run_broker(filename);

	unlink(filename);

	return 0;
}