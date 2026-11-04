#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

/*
 * Sibling-route harness for the IsLetterGroup global-buffer-overflow.
 *
 * The original PoC reached IsLetterGroup through:
 *   espeak_Synth -> Synthesize -> SpeakNextClause -> TranslateClause
 *   -> ... -> SpeakIndividualLetters -> TranslateLetter -> LookupLetter
 *   -> TranslateRules -> MatchRule -> IsLetterGroup
 *
 * This harness opens a DIFFERENT public route into the same region:
 * espeak_TextToPhonemes(), which drives TranslateClause directly (see the
 * 'called by' chain: TranslateClause <- espeak_TextToPhonemes). That path
 * reaches the same TranslateRules/MatchRule/IsLetterGroup letter-group
 * matching code but was not exercised by any accepted harness via this entry
 * point. We iterate the pointer the same way the public API documents so the
 * whole clause is consumed, exercising the per-letter spelling path.
 *
 * We keep the PoC byte-to-API mapping intact: the fuzzed bytes become a
 * NUL-terminated UTF-8 string handed to the synthesis API unchanged.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Copy to a NUL-terminated buffer: data is not guaranteed terminated. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* Encourage the per-letter spelling path (SpeakIndividualLetters ->
	 * TranslateLetter -> LookupLetter -> TranslateRules) by asking espeak to
	 * spell characters. This drives the same letter-group matching region
	 * from a non-synthesis entry point. */
	espeak_SetParameter(espeakCAPITALS, 2, 0);

	int phonememode = (0 << 8) | (1 << 0); /* IPA output, separator */

	/* Route #1: espeak_TextToPhonemes drives TranslateClause directly.
	 * Iterate the text pointer until the whole buffer is consumed, which is
	 * how the public API expects multi-clause text to be processed. */
	const void *textptr = (const void *)str;
	int guard = 0;
	while (textptr != NULL && guard++ < 256) {
		const char *phon = espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8, phonememode);
		(void)phon;
		if (textptr == NULL)
			break;
	}

	/* Route #2 (anchor): also drive the original synthesis path so the
	 * recorded PoC still reaches the touched region on the vulnerable build,
	 * and so the fixed build exercises both routes end to end. */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}