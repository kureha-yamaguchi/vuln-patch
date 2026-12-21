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
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	char *text;
	char *phoneme_text;
	const void *cursor;
	size_t i;

	if (size == 0 || size > 16384)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/*
	 * Preserve every input byte and its position. Extra NULs after the
	 * terminator give the UTF-8 decoder room for bounded lookahead without
	 * changing the string presented to either API.
	 */
	text = malloc(size + 17);
	phoneme_text = malloc(size + 17);
	if (text == NULL || phoneme_text == NULL) {
		free(text);
		free(phoneme_text);
		return 0;
	}
	memcpy(text, data, size);
	memcpy(phoneme_text, data, size);
	memset(text + size, 0, 17);
	memset(phoneme_text + size, 0, 17);

	/* Exercise clause translation independently of waveform synthesis. */
	cursor = phoneme_text;
	for (i = 0; i < 16; i++) {
		const void *previous = cursor;
		const char *result;

		if (cursor == NULL ||
		    (uintptr_t)cursor - (uintptr_t)phoneme_text >= size ||
		    *(const char *)cursor == '\0')
			break;

		result = espeak_TextToPhonemes(&cursor, flags, 0);
		if (result == NULL || cursor == previous)
			break;
	}

	/* Keep the reference harness's bytes-to-synthesis mapping intact. */
	espeak_Synth(text, size + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(phoneme_text);
	free(text);
	return 0;
}