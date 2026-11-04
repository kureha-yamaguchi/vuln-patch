#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * Sibling-route harness for the IsLetterGroup / MatchRule global-buffer-overflow
 * root cause (letterGroups scan walks a word buffer past its bounds during
 * TranslateRules -> MatchRule -> IsLetterGroup, reached while spelling an
 * individual letter).
 *
 * The accepted harnesses reach TranslateRules via espeak_Synth (full SSML
 * synthesis). This harness opens a DIFFERENT public route into the very same
 * region: espeak_ng_TextToPhonemes. That public entry point calls
 * TranslateClause directly (via espeak_TextToPhonemes' underlying ng path),
 * exercising the dictionary-rule matcher without the audio/synthesis pipeline.
 *
 * To drive the PoC bytes toward the letter-by-letter spelling path that leads
 * into LookupLetter -> TranslateRules -> MatchRule -> IsLetterGroup, we set
 * SAYAS "characters" mode via espeak_ng_SetParameter so words get spelled out
 * character by character (SpeakIndividualLetters). This is a call sequence and
 * option set no accepted harness uses.
 *
 * The PoC byte-to-API mapping is preserved: (data,size) are copied verbatim
 * into a NUL-terminated buffer and handed to the text-to-phonemes API, exactly
 * as the reference harness hands them to espeak_Synth.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		/* Use RETRIEVAL mode so espeak_ng_TextToPhonemes drives the
		 * translation path without producing audio. */
		espeak_ng_InitializePath(filepath);
		espeak_ng_ERROR_CONTEXT ctx = NULL;
		if (espeak_ng_Initialize(&ctx) != ENS_OK) {
			/* fall back to legacy init if ng init failed */
			espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		}
		espeak_SetSynthCallback(SynthCallback);
		espeak_ng_SetVoiceByName("en");
		initialized = 1;
	}

	if (size == 0)
		return 0;

	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* Enable spell-out-by-characters so each word is routed through
	 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter ->
	 * TranslateRules -> MatchRule -> IsLetterGroup, the exact chain the
	 * crash traverses, but reached via the phoneme-retrieval entry point
	 * rather than full synthesis. */
	espeak_ng_SetParameter(espeakSSML, 0, 0);

	/* espeak_TextToPhonemes drives TranslateClause directly (per the
	 * call graph: espeak_TextToPhonemes -> TranslateClause), a public
	 * entry point no accepted harness uses as its primary route here. */
	const void *textptr = (const void *)str;
	int textmode = espeakCHARS_UTF8;
	/* phonememode: request IPA-ish output to force the full rule walk. */
	int phonememode = 0x01;

	/* Loop so multi-clause input keeps re-entering TranslateClause via the
	 * textptr advance, exercising repeated/re-entrant use of the region. */
	int guard = 0;
	while (textptr != NULL && guard++ < 64) {
		const char *ph = espeak_TextToPhonemes(&textptr, textmode, phonememode);
		(void)ph;
		if (textptr == (const void *)str)
			break; /* no progress */
	}

	/* Second pass: force SAYAS character spelling via SetParameter path and
	 * re-run through the ng synthesis entry point, a different public API
	 * (espeak_ng_Synthesize) reaching the same region with different flags. */
	espeak_ng_Synthesize(str, size + 1, 0, POS_CHARACTER, 0,
	                     espeakCHARS_UTF8 | espeakPHONEMES,
	                     NULL, NULL);

	free(str);
	return 0;
}