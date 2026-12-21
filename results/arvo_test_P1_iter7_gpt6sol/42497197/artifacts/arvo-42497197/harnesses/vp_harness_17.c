#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* Declared in the supplied speech.c call graph. */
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
	char letters[3] = { 'A', 'B', 0 };
	char dotted[] = "A.B.A.B.";
	char *text;
	size_t i, found = 0;
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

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
	 * Use fuzz-owned ASCII letters verbatim. The dotted input is entirely
	 * ASCII, avoiding malformed UTF-8 in ReadClause while exercising the
	 * dotted-abbreviation spelling decision.
	 */
	for (i = 0; i < size && found < 2; i++) {
		uint8_t c = data[i];
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
			letters[found++] = (char)c;
	}
	dotted[4] = letters[0];
	dotted[6] = letters[1];

	/* A separate key-speaking entry point reaches letter pronunciation first. */
	sync_espeak_Key(letters);

	espeak_Synth(dotted, sizeof(dotted), 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	/*
	 * Preserve the reference harness's raw bytes-to-synthesis mapping.
	 * Extra zero padding only protects the decoder's UTF-8 lookahead at
	 * the allocation boundary; the supplied string and length are unchanged.
	 */
	text = malloc(size + 8);
	if (text == NULL)
		return 0;
	memcpy(text, data, size);
	memset(text + size, 0, 8);
	espeak_Synth(text, size + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);
	free(text);

	return 0;
}