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
	if (argc && argv && *argv && *argc > 0 && (*argv)[0]) {
		char *path = strdup((*argv)[0]);
		if (path)
			filepath = dirname(path);
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	const void *cursor;
	char *str;
	unsigned int clause;

	if (size > 16384)
		return 0;

	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* Translate the unchanged text through the clause-only public API first. */
	cursor = str;
	for (clause = 0; cursor && clause < 16; clause++) {
		const void *before = cursor;
		const char *phonemes =
			espeak_TextToPhonemes(&cursor, synth_flags, 0);

		if (phonemes)
			phoneme_sink ^= (unsigned char)phonemes[0];
		if (!phonemes || cursor == before)
			break;
	}

	/* Preserve the reference target's bytes-to-synthesis mapping. */
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);
	free(str);
	return 0;
}