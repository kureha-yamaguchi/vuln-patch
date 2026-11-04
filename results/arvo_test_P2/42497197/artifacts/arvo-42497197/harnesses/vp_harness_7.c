#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * Sibling-route harness.
 *
 * The accepted set reaches IsLetterGroup / TranslateRules / SpeakIndividualLetters
 * only via espeak_Synth / espeak_TextToPhonemes (SSML text path).
 *
 * This harness opens a DIFFERENT public route into the same region:
 *   - espeak_ng_SpeakKeyName  -> sync_espeak_Key  -> TranslateClause -> ...
 *   - espeak_ng_SpeakCharacter-> sync_espeak_Char -> TranslateClause -> ...
 *
 * Both of these are the "spell this key / character" paths which force
 * SpeakIndividualLetters / TranslateLetter / LookupLetter / TranslateRules
 * (and therefore MatchRule / IsLetterGroup) with word fragments that the
 * ordinary text synthesis path shapes very differently.  The fuzzed bytes
 * still drive the same parsed state, but through entry points no accepted
 * harness calls, so on the fixed build the fuzzer explores this route fresh.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_ng_InitializePath(filepath);
		espeak_ng_ERROR_CONTEXT ctx = NULL;
		if (espeak_ng_Initialize(&ctx) != ENS_OK)
			return 0;
		if (espeak_ng_InitializeOutput(ENOUTPUT_MODE_SYNCHRONOUS, 0, NULL) != ENS_OK)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		espeak_ng_SetVoiceByName("en");
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Use the first byte to select among the sibling spelling routes so the
	 * fuzzer's mutations cover all of them, and so the recorded PoC (which is
	 * raw bytes shaped for the text path) still drives real state. */
	uint8_t mode = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* NUL-terminated copy of the payload for the string-taking APIs. */
	char *str = malloc(plen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, plen);
	str[plen] = 0;

	switch (mode & 0x03) {
	case 0: {
		/* Key-name spelling path: sync_espeak_Key -> TranslateClause ->
		 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter ->
		 * TranslateRules -> MatchRule -> IsLetterGroup. */
		espeak_ng_SpeakKeyName(str);
		espeak_ng_Synchronize();
		break;
	}
	case 1: {
		/* Single-character spelling path: sync_espeak_Char. Build a wide
		 * character from the leading payload bytes so arbitrary code points
		 * (including non-Latin ones that trigger letter-group lookups) reach
		 * TranslateLetter / LookupLetter. */
		wchar_t wc = 0;
		size_t take = plen < sizeof(wchar_t) ? plen : sizeof(wchar_t);
		for (size_t i = 0; i < take; i++)
			wc |= ((wchar_t)payload[i]) << (8 * i);
		espeak_ng_SpeakCharacter(wc);
		espeak_ng_Synchronize();
		break;
	}
	default: {
		/* Force the "spell it out" option so ordinary text synthesis is
		 * routed through SpeakIndividualLetters for every character — another
		 * way into the same region, exercised with SSML-shaped bytes (keeps
		 * the recorded PoC meaningful for this branch). */
		espeak_SetParameter(espeakSPELLCHARS, 1, 0);
		int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
		espeak_ng_Synthesize(str, plen + 1, 0, POS_CHARACTER, 0,
		                     synth_flags, NULL, NULL);
		espeak_ng_Synchronize();
		espeak_SetParameter(espeakSPELLCHARS, 0, 0);
		break;
	}
	}

	free(str);
	return 0;
}