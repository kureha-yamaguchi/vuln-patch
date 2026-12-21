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
	static const char prefix[] = "<mark name=\"h6\"/>a";
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	size_t offset, span, prefix_len, variant_len;
	char *variant, *str;

	/* Keep the recorded 1900-byte input eligible while bounding synthesis work. */
	if (size > 8192)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * Exercise a distinct public entry point before the anchored call.
	 * The fuzz-selected, unmodified byte span follows an ordinary-word
	 * prefix and ends immediately before a fixed word separator.
	 */
	offset = size ? (size_t)data[0] % size : 0;
	span = size - offset;
	if (size >= 2 && span > data[1])
		span = data[1];

	prefix_len = sizeof(prefix) - 1;
	variant_len = prefix_len + span + 2;
	variant = malloc(variant_len + 1);
	if (variant == NULL)
		return 0;
	memcpy(variant, prefix, prefix_len);
	if (span != 0)
		memcpy(variant + prefix_len, data + offset, span);
	variant[prefix_len + span] = ' ';
	variant[prefix_len + span + 1] = '.';
	variant[variant_len] = 0;

	espeak_Synth_Mark(variant, variant_len + 1, "h6", 0, flags, NULL, NULL);
	free(variant);

	/* Preserve the reference harness's exact bytes-to-API mapping. */
	str = malloc(size + 1);
	if (str == NULL)
		return 0;
	if (size != 0)
		memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0, flags, NULL, NULL);
	free(str);

	return 0;
}