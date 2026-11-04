#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Broker check of config only.
 *
 * Root cause under test: config__cleanup -> config__bridge_cleanup ->
 * mosquitto__free performs a free on a pointer that may have already been
 * freed during config__read_file (conf.c:2501). The reference harness drives
 * mosquitto_fuzz_main once. This harness opens a DIFFERENT route into the same
 * cleanup region by:
 *   (a) running the config parse+cleanup path repeatedly / re-entrantly on the
 *       SAME bridge-containing config, so any residual/aliased pointer that
 *       config__cleanup frees is exercised across multiple read/cleanup cycles;
 *   (b) feeding the parser a second file derived from the same bytes with an
 *       extra connection stanza appended, forcing the bridge array growth path
 *       and a second config__bridge_cleanup iteration.
 *
 * The bytes-to-file mapping for the primary input is preserved verbatim so the
 * recorded PoC remains a valid seed.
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

	if(argv[0] && argv[1] && argv[2] && argv[3]){
		mosquitto_fuzz_main(argc, argv);
	}

	for(int i=0; i<argc; i++){
		free(argv[i]);
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[100];
	char filename2[100];
	FILE *fptr;

	/* Primary file: exact same bytes-to-file mapping as the reference harness
	 * so the recorded PoC seeds this harness correctly. */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 0;
	fwrite(data, 1, size, fptr);
	fclose(fptr);

	/* ROUTE 1: run the config parse + config__cleanup / config__bridge_cleanup
	 * path multiple times in the same process. On the vulnerable build the
	 * known double-free trips on the first run. On a fixed build, re-entrant
	 * repetition exercises the cleanup region again with fresh allocations,
	 * surfacing any state-dependent free that only manifests on a later pass. */
	run_broker(filename);
	run_broker(filename);

	/* ROUTE 2: derive a second config from the same bytes with an additional
	 * bridge connection stanza appended. This forces config__read_file to
	 * allocate and later config__cleanup to iterate config__bridge_cleanup over
	 * more than one bridge entry, driving the bridge-array growth / cleanup loop
	 * that the single-stanza PoC does not reach. The original fuzzed bytes are
	 * still written unmodified as the leading content, so the parser sees the
	 * same prefix state the PoC established. */
	snprintf(filename2, sizeof(filename2), "/tmp/mosquitto_%d_b.conf", getpid());
	fptr = fopen(filename2, "wb");
	if(fptr){
		fwrite(data, 1, size, fptr);
		static const char extra[] =
			"\n"
			"connection bridge_extra_sibling\n"
			"address 127.0.0.1:1883\n"
			"topic # out 0\n"
			"topic # in 0\n"
			"remote_username u\n"
			"remote_password p\n"
			"local_clientid lc\n"
			"bridge_cafile /nonexistent\n";
		fwrite(extra, 1, sizeof(extra) - 1, fptr);
		fclose(fptr);

		run_broker(filename2);

		unlink(filename2);
	}

	unlink(filename);

	return 0;
}