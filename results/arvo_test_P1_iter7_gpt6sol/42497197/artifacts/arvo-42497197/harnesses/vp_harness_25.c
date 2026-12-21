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
	char word[32];
	size_t n = 0;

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
	 * Exercise ordinary word rules at a fixed word boundary before the
	 * recorded PoC call. Copy only unchanged ASCII letters into this
	 * separate route: malformed UTF-8 must not enter its text decoder.
	 */
	word[n++] = 'a';
	for (size_t i = 0; i < size && n < sizeof(word) - 3; i++) {
		uint8_t c = data[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
			word[n++] = (char)c;
	}
	word[n++] = ' ';
	word[n++] = '.';
	word[n] = '\0';

	espeak_ng_Synthesize(word, n + 1, 0, POS_CHARACTER, 0,
			    espeakCHARS_UTF8, NULL, NULL);

	{
		const void *text = word;
		espeak_TextToPhonemes(&text, 1, 0);
	}

	/*
	 * Preserve the reference harness's bytes, terminator, length and flags
	 * for the seeded PoC. Extra zeroed storage beyond the terminator keeps
	 * speculative UTF-8 decoder reads from becoming an unrelated finding.
	 */
	char *str = calloc(size + 65, 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = '\0';
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
		     espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
		     NULL, NULL);
	free(str);
	return 0;
}