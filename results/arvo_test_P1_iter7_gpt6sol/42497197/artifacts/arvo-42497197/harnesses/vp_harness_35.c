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
	size_t text_length;
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	int ascii_text = 1;

	if (size == 0 || size > 8192)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/*
	 * Punctuation spelling changes which characters enter letter
	 * pronunciation, without changing the reference input bytes or its
	 * synthesis flags.
	 */
	espeak_SetParameter(espeakPUNCTUATION,
			    (data[0] & 1) ? espeakPUNCT_ALL : espeakPUNCT_NONE,
			    0);

	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
		     synth_flags, NULL, NULL);

	/*
	 * Keep malformed UTF-8 out of the separate clause-decoding route.
	 * For eligible inputs, TextToPhonemes receives the very same string,
	 * not a re-encoded or shortened copy.
	 */
	text_length = strlen(str);
	for (size_t i = 0; i < text_length; i++) {
		if ((unsigned char)str[i] >= 0x80) {
			ascii_text = 0;
			break;
		}
	}

	if (ascii_text) {
		const void *cursor = str;
		const uintptr_t end = (uintptr_t)(str + text_length);

		for (int clause = 0; clause < 4; clause++) {
			const void *previous;
			const char *phonemes;

			if (cursor == NULL ||
			    (uintptr_t)cursor < (uintptr_t)str ||
			    (uintptr_t)cursor >= end ||
			    *(const char *)cursor == '\0')
				break;

			previous = cursor;
			phonemes = espeak_TextToPhonemes(&cursor, synth_flags, 0);
			if (phonemes == NULL || cursor == previous)
				break;
		}
	}

	free(str);
	return 0;
}