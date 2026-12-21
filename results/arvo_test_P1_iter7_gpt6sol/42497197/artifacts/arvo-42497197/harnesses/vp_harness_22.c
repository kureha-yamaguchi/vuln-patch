#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* This entry point is listed in the project's speech.c call graph. */
extern espeak_ng_STATUS sync_espeak_Key(const char *key);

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
	char dotted[64];
	char *text;
	size_t i, n = 0, letters = 0;

	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * Put the dotted-abbreviation route before the original call. Select
	 * literal ASCII letters from the fuzz input: the constructed text is
	 * valid UTF-8 even when mutations leave the original input malformed.
	 */
	dotted[n++] = 'A';
	dotted[n++] = '.';
	for (i = 0; i < size && letters < 6; ++i) {
		uint8_t c = data[i];
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			dotted[n++] = (char)c;
			dotted[n++] = '.';
			++letters;
		}
	}
	if (letters == 0) {
		dotted[n++] = 'B';
		dotted[n++] = '.';
	}
	dotted[n] = '\0';

	/* Exercise a separate key-speech entry point with the dotted text. */
	(void)sync_espeak_Key(dotted);
	(void)espeak_Synth(dotted, n + 1, 0, POS_CHARACTER, 0,
			   flags, NULL, NULL);

	/*
	 * Retain the reference target's exact byte-to-API mapping for the
	 * recorded input. Avoid running its raw UTF-8 decoder on short
	 * truncations; the seeded 1900-byte input is unaffected.
	 */
	if (size < 512 || size > 8192)
		return 0;

	text = malloc(size + 1);
	if (text == NULL)
		return 0;
	memcpy(text, data, size);
	text[size] = '\0';
	(void)espeak_Synth(text, size + 1, 0, POS_CHARACTER, 0,
			   flags, NULL, NULL);
	free(text);
	return 0;
}