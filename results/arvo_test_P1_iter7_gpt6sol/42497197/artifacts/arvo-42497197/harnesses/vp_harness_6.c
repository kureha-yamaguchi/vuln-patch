#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

static char *filepath;
static int initialized;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	if (argc && argv && *argc > 0 && *argv && (*argv)[0]) {
		char *path = strdup((*argv)[0]);
		if (path)
			filepath = dirname(path);
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char phoneme_prefix[] = "\xE2\x81\xB7 ";
	static const char spelling_prefix[] =
		"<say-as interpret-as=\"characters\">\xE2\x81\xB7</say-as> ";
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	char *raw, *phoneme_text, *spelling_text;
	const void *cursor;
	size_t prefix_len;

	if (size > 4096)
		return 0;

	if (!initialized) {
		int rate;

		initialized = -1;
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		rate = espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		if (rate <= 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);

		/* TextToPhonemes needs a selected voice before its first call. */
		if (espeak_ng_SetVoiceByName("en") != ENS_OK)
			return 0;
		initialized = 1;
	}
	if (initialized != 1)
		return 0;

	raw = malloc(size + 1);
	phoneme_text = malloc(size + sizeof(phoneme_prefix));
	spelling_text = malloc(size + sizeof(spelling_prefix));
	if (!raw || !phoneme_text || !spelling_text) {
		free(raw);
		free(phoneme_text);
		free(spelling_text);
		return 0;
	}

	/* Preserve the reference harness's exact bytes-to-synthesis mapping. */
	memcpy(raw, data, size);
	raw[size] = '\0';

	prefix_len = sizeof(phoneme_prefix) - 1;
	memcpy(phoneme_text, phoneme_prefix, prefix_len);
	memcpy(phoneme_text + prefix_len, data, size);
	phoneme_text[prefix_len + size] = '\0';

	prefix_len = sizeof(spelling_prefix) - 1;
	memcpy(spelling_text, spelling_prefix, prefix_len);
	memcpy(spelling_text + prefix_len, data, size);
	spelling_text[prefix_len + size] = '\0';

	/* Exercise clause translation through a separate public entry point. */
	cursor = phoneme_text;
	(void)espeak_TextToPhonemes(&cursor, espeakCHARS_UTF8, 0);

	/* Explicitly spell the superscript before synthesizing the raw anchor. */
	(void)espeak_Synth(spelling_text, size + sizeof(spelling_prefix),
			   0, POS_CHARACTER, 0, flags, NULL, NULL);
	(void)espeak_Synth(raw, size + 1, 0, POS_CHARACTER, 0,
			   flags, NULL, NULL);

	free(spelling_text);
	free(phoneme_text);
	free(raw);
	return 0;
}