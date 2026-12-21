#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

static int initialized;
static char *filepath;
static volatile unsigned char phoneme_sink;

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
	if (argv != NULL && *argv != NULL && (*argv)[0] != NULL) {
		char *path = strdup((*argv)[0]);
		if (path != NULL)
			filepath = dirname(path);
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size > 8192)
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
	 * Preserve the reference harness's input string and synth arguments.
	 * Extra zeroed allocation after its terminator gives the decoder room
	 * for lookahead without changing any byte of the string it receives.
	 */
	char *str = calloc(size + 1 + 64, 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/*
	 * Exercise clause translation before the anchored synthesis call.
	 * The 8-bit text mode avoids the unrelated UTF-8 input-decoder path;
	 * the dictionary still receives text derived from these same bytes.
	 */
	const void *cursor = str;
	for (unsigned int clause = 0; clause < 16 && cursor != NULL; clause++) {
		const void *previous = cursor;
		const char *phonemes = espeak_TextToPhonemes(
			&cursor, espeakCHARS_8BIT | espeakSSML, 0);
		if (phonemes != NULL)
			phoneme_sink ^= (unsigned char)phonemes[0];
		if (phonemes == NULL || cursor == previous)
			break;
	}

	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
		     espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
		     NULL, NULL);
	free(str);
	return 0;
}