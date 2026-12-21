#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

static int initialized;
static int anchor_done;
static char *filepath;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char letters[] = "abcdefghijklmnopqrstuvwxyz";
	char variant[2 + 32 + 2];
	size_t i, n;

	if (size == 0 || size > 4096)
		return 0;

	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * Replay the first substantial input with the reference harness's
	 * exact bytes-to-API mapping. Do not repeatedly feed mutated,
	 * malformed UTF-8 into the unrelated clause decoder.
	 */
	if (!anchor_done && size >= 512) {
		char *str = malloc(size + 1);
		if (str == NULL)
			return 0;
		memcpy(str, data, size);
		str[size] = 0;
		anchor_done = 1;
		espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
		             espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
		             NULL, NULL);
		free(str);
	}

	/*
	 * Keep the normal dictionary loaded and start an ordinary word with
	 * a two-letter rule-chain candidate. Every suffix byte can select
	 * any ASCII letter, while the constructed text stays valid UTF-8
	 * and cannot enter the SSML decoder.
	 */
	variant[0] = 't';
	variant[1] = 'h';
	n = size < 32 ? size : 32;
	for (i = 0; i < n; i++)
		variant[2 + i] = letters[data[i] % 26];
	variant[2 + n] = ' ';
	variant[3 + n] = 0;

	espeak_ng_Synthesize(variant, 4 + n, 0, POS_CHARACTER, 0,
	                     espeakCHARS_UTF8, NULL, NULL);
	return 0;
}