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
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	if (size > 8192)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Preserve the reference target's mapping for the recorded seed. */
	str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);
	free(str);

	/* Start an ordinary word with a two-character rule-chain candidate.
	 * The remaining bytes are entirely fuzz-controlled. */
	variant = malloc(size + 4);
	if (variant == NULL)
		return 0;
	variant[0] = 't';
	variant[1] = 'h';
	memcpy(variant + 2, data, size);
	variant[size + 2] = ' ';
	variant[size + 3] = 0;
	espeak_ng_Synthesize(variant, size + 4, 0, POS_CHARACTER, 0,
	                     espeakCHARS_UTF8, NULL, NULL);
	free(variant);

	return 0;
}