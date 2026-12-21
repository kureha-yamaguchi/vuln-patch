#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

static int initialized;
static int reference_called;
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
	static const char *const voices[] = {
		"en", "en-us", "de", "fr", "es", "it"
	};
	char word[96];
	size_t i, n;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * Exercise ordinary word rules with a fuzz-derived word immediately
	 * followed by a fixed separator. Copy eligible input bytes unchanged;
	 * ASCII text avoids the unrelated malformed-UTF-8 decoder path.
	 */
	if (size != 0) {
		word[0] = ' ';
		word[1] = ' ';
		word[2] = 'a';
		n = 3;
		for (i = 0; i < size && i < 4096 && n < sizeof(word) - 2; ++i) {
			uint8_t c = data[i];
			if ((c >= 'a' && c <= 'z') ||
			    (c >= 'A' && c <= 'Z'))
				word[n++] = (char)c;
		}
		word[n++] = ' ';
		word[n] = '\0';

		/* Voice selection changes the loaded dictionary's rule groups. */
		espeak_SetVoiceByName(voices[data[0] %
			(sizeof(voices) / sizeof(voices[0]))]);
		espeak_Synth(word, n + 1, 0, POS_CHARACTER, 0,
		             espeakCHARS_8BIT, NULL, NULL);
	}

	/*
	 * Preserve the reference harness's exact bytes-to-API mapping for the
	 * seeded PoC. Run this UTF-8 route only once: subsequent mutations are
	 * explored through the ASCII word-rule route above, rather than through
	 * the unrelated malformed-UTF-8 decoder defect.
	 */
	if (!reference_called && size != 0 && size <= 8192) {
		char *str = malloc(size + 1);
		if (str != NULL) {
			reference_called = 1;
			memcpy(str, data, size);
			str[size] = 0;
			espeak_SetVoiceByName("en");
			espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
			             espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
			             NULL, NULL);
			free(str);
		}
	}

	return 0;
}