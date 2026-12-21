#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

static int initialized;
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
	char *str;
	char *variant;
	size_t i, n;

	if (size > 4096)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Preserve the reference target's input bytes, terminator, size and flags.
	 * Extra zero-filled allocation space protects against decoder lookahead
	 * without changing the string passed to the API. */
	str = calloc(size + 17, 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
	             espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
	             NULL, NULL);
	free(str);

	/* Start an ordinary word with a two-byte rule group. Keep fuzz-owned
	 * printable ASCII bytes in the word, avoiding malformed UTF-8 in the
	 * decoder before dictionary matching. */
	variant = calloc(size + 20, 1);
	if (variant == NULL)
		return 0;
	variant[0] = 't';
	variant[1] = 'h';
	n = 2;
	for (i = 0; i < size && n < 258; i++) {
		if (data[i] >= 0x21 && data[i] <= 0x7e)
			variant[n++] = (char)data[i];
	}
	variant[n++] = ' ';
	variant[n] = 0;

	espeak_ng_Synthesize(variant, n + 1, 0, POS_CHARACTER, 0,
	                     espeakCHARS_UTF8, NULL, NULL);
	free(variant);
	return 0;
}