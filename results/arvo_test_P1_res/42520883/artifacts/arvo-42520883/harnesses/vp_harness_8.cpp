/*
Copyright (c) 2023 Cedalo GmbH

All rights reserved. This program and the accompanying materials
are made available under the terms of the Eclipse Public License 2.0
and Eclipse Distribution License v1.0 which accompany this distribution.

SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
*/

#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

/*
 * Broker check of config only, the config isn't used.
 *
 * ROUTE DIVERSITY NOTE:
 * The reference harness invokes mosquitto_fuzz_main() with a fixed argv of
 *   {"mosquitto", "--test-config", "-c", <file>}
 * which parses the config and then tears it down via config__parse_args ->
 * config__read -> config__read_file (allocating the bridge strings) and
 * finally config__cleanup -> config__bridge_cleanup -> mosquitto__free.
 *
 * To open a DIFFERENT route into the same region we vary the broker's
 * command-line invocation itself, derived from the fuzz input.  The broker's
 * own argument parser (config__parse_args / mosquitto_fuzz_main) is driven
 * with different option combinations before the config file is read, so the
 * config state fed into config__cleanup / config__bridge_cleanup is reached
 * through a distinct command-line path (extra -c passes, duplicate test-config
 * flags, port override, daemon flag) rather than the single fixed argv the
 * reference harness uses.  The same PoC bytes still land in the config file
 * and still flow into config__read_file exactly as before, preserving the
 * byte-to-API mapping that makes the recorded PoC a valid seed.
 */

/* The broker fuzz-only main function. */
extern "C" int mosquitto_fuzz_main(int argc, char *argv[]);

/*
 * Run the broker with a caller-supplied argv vector.  Each element must be a
 * heap-allocated C string owned by this function.
 */
static void run_broker_argv(char **argv, int argc)
{
	mosquitto_fuzz_main(argc, argv);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[100];
	FILE *fptr;

	/*
	 * IMPORTANT: keep the reference harness byte-to-API mapping EXACTLY.
	 * The whole (data, size) buffer is written verbatim as the config file
	 * content, with no prefix consumed and no re-encoding, so the recorded
	 * PoC flows into config__read_file identically.
	 */
	snprintf(filename, sizeof(filename), "/tmp/mosquitto_%d.conf", getpid());
	fptr = fopen(filename, "wb");
	if(!fptr) return 1;
	fwrite(data, 1, size, fptr);
	fclose(fptr);

	/*
	 * Derive a command-line *variant* from a single byte of the input so the
	 * fuzzer can explore additional broker argument-parsing paths into the
	 * same cleanup region.  The chosen byte is derived from the content but
	 * does NOT alter the config bytes written above, so the PoC still parses
	 * identically (variant 0 below is the plain reference-equivalent path).
	 *
	 * We read from the END of the buffer so that the leading config bytes
	 * (which the PoC relies on) are untouched by the selection.
	 */
	unsigned sel = 0;
	if(size > 0){
		sel = (unsigned)data[size - 1] % 5u;
	}

	/* Build the argv variant. All strings are heap-allocated and freed. */
	char *argv[8];
	int argc = 0;

	argv[argc++] = strdup("mosquitto");

	switch(sel){
	case 0:
		/* Reference-equivalent path (the PoC's native route). */
		argv[argc++] = strdup("--test-config");
		argv[argc++] = strdup("-c");
		argv[argc++] = strdup(filename);
		break;
	case 1:
		/* Duplicate test-config flag + single -c. */
		argv[argc++] = strdup("--test-config");
		argv[argc++] = strdup("--test-config");
		argv[argc++] = strdup("-c");
		argv[argc++] = strdup(filename);
		break;
	case 2:
		/* Port override before config file. */
		argv[argc++] = strdup("--test-config");
		argv[argc++] = strdup("-p");
		argv[argc++] = strdup("1884");
		argv[argc++] = strdup("-c");
		argv[argc++] = strdup(filename);
		break;
	case 3:
		/* Two -c passes with the same file (re-parse / re-read path). */
		argv[argc++] = strdup("--test-config");
		argv[argc++] = strdup("-c");
		argv[argc++] = strdup(filename);
		argv[argc++] = strdup("-c");
		argv[argc++] = strdup(filename);
		break;
	case 4:
	default:
		/* -c before --test-config (argument order variation). */
		argv[argc++] = strdup("-c");
		argv[argc++] = strdup(filename);
		argv[argc++] = strdup("--test-config");
		break;
	}

	run_broker_argv(argv, argc);

	for(int i = 0; i < argc; i++){
		free(argv[i]);
	}

	unlink(filename);

	return 0;
}