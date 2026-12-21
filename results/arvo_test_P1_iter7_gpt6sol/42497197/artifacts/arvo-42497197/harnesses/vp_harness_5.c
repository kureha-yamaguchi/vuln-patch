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
	/* U+207F is superscript n. Character spelling can substitute 'n'
	 * and perform a second LookupLetter on its single-letter buffer. */
	static const char prefix[] =
		"<say-as interpret-as=\"characters\">\xE2\x81\xBF </say-as> ";
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	const size_t prefix_size = sizeof(prefix) - 1;
	char *variant, *raw;
	const void *textptr;

	if (size > 8192)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	variant = malloc(prefix_size + size + 1);
	raw = malloc(size + 1);
	if (variant == NULL || raw == NULL) {
		free(variant);
		free(raw);
		return 0;
	}

	memcpy(variant, prefix, prefix_size);
	memcpy(variant + prefix_size, data, size);
	variant[prefix_size + size] = 0;

	/* Exercise clause translation through a distinct public entry point
	 * before either synthesis call. Do not filter or re-encode the span. */
	textptr = variant;
	espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8 | espeakSSML, 0);
	espeak_Synth(variant, prefix_size + size + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	/* Preserve the reference harness's exact bytes-to-synthesis mapping. */
	memcpy(raw, data, size);
	raw[size] = 0;
	espeak_Synth(raw, size + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(raw);
	free(variant);
	return 0;
}