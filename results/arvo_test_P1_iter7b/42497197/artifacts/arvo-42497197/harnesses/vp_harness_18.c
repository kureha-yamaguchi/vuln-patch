#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0; // don't abort on init failure
		espeak_SetSynthCallback(SynthCallback);
		// ensure a voice/translator is selected so the dictionary region is reachable
		espeak_ng_SetVoiceByName("en");
		initialized = 1;
	}

	// Route: wrap the fuzz payload inside an SSML <say-as interpret-as="characters">
	// element so that every character of the payload is spelled individually.
	// This drives TranslateWord3 -> SpeakIndividualLetters -> TranslateLetter ->
	// LookupLetter (H3), where multibyte/high-codepoint letters exercise the
	// single_letter[10] fixed-buffer length assumption and feed under-bounded
	// words into TranslateRules -> MatchRule -> IsLetterGroup.
	//
	// We build the SSML container IN THE HARNESS (fixed tag bytes) and splice the
	// raw fuzz bytes into the content field, so the fuzzer starts inside the
	// letter-spelling dialect instead of having to discover it.

	static const char pre[]  = "<say-as interpret-as=\"characters\">";
	static const char post[] = "</say-as>";
	const size_t prelen  = sizeof(pre) - 1;
	const size_t postlen = sizeof(post) - 1;

	// Container route first: builds and synthesizes the wrapped payload.
	{
		size_t total = prelen + size + postlen;
		char *str = (char *)malloc(total + 1);
		if (str) {
			memcpy(str, pre, prelen);
			if (size) memcpy(str + prelen, data, size);
			memcpy(str + prelen + size, post, postlen);
			str[total] = 0;

			int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
			// Pass the full allocated content length including the NUL terminator,
			// mirroring the reference harness's (buffer, len+1) mapping exactly.
			espeak_Synth((char *)str, total + 1, 0, POS_CHARACTER, 0,
			             flags, NULL, NULL);
			free(str);
		}
	}

	// Anchor route: replay the PoC bytes through the exact reference mapping,
	// so the seeded PoC still drives the same unbounded word processing.
	// This keeps the byte-to-API mapping identical to the reference harness.
	{
		int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
		char *str = (char *)malloc(size + 1);
		if (str) {
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			free(str);
		}
	}

	return 0;
}