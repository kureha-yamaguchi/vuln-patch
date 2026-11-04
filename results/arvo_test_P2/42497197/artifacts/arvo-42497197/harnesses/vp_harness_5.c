#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stdio.h>
#include <stddef.h>
#include <wchar.h>

static int initialized = 0;
static FILE *trace_sink = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		trace_sink = fopen("/dev/null", "w");
		initialized = 1;
	}

	unsigned int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* Same bytes-to-API mapping as the reference harness: raw bytes,
	 * NUL terminated, size+1 passed as length. */
	char *str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* New option path: enable rule tracing so TranslateRules / MatchRule
	 * run with option_phonemes & espeakPHONEMES_TRACE set (the trace
	 * branch in TranslateRules and the phoneme-string dump in
	 * SpeakNextClause). Output goes to /dev/null. */
	if (trace_sink != NULL)
		espeak_SetPhonemeTrace(espeakPHONEMES_TRACE | espeakPHONEMES_SHOW, trace_sink);

	/* New entry point: espeak_ng_Synthesize directly (not via espeak_Synth),
	 * driving the same text into SpeakNextClause -> TranslateClause ->
	 * TranslateWord -> SpeakIndividualLetters -> TranslateLetter ->
	 * LookupLetter -> TranslateRules -> MatchRule -> IsLetterGroup. */
	unsigned int uid = 0;
	espeak_ng_Synthesize(str, size + 1, 0, POS_CHARACTER, 0,
	                     synth_flags, &uid, NULL);

	/* Turn tracing back off for the next route. */
	if (trace_sink != NULL)
		espeak_SetPhonemeTrace(0, trace_sink);

	/* Second new entry point: speak individual characters through
	 * espeak_ng_SpeakCharacter -> sync_espeak_Char, which builds an
	 * SSML <say-as interpret-as="characters"> wrapper and goes through
	 * the spelling path (TranslateLetter / LookupLetter / TranslateRules)
	 * with whatever voice/language state the previous SSML left behind. */
	if (size > 0) {
		size_t n = size < 4 ? size : 4;
		for (size_t i = 0; i < n; i++) {
			wchar_t ch = (wchar_t)data[i];
			if (ch == 0)
				continue;
			espeak_ng_SpeakCharacter(ch);
		}
		/* A non-ASCII code point assembled from the input, to reach
		 * letter groups of non-Latin alphabets. */
		if (size >= 2) {
			wchar_t wide = (wchar_t)(((unsigned int)data[0] << 8) | data[1]);
			if (wide > 0x7f && wide < 0xd800)
				espeak_ng_SpeakCharacter(wide);
		}
	}

	/* Finally re-run the text through the plain-text (non-SSML) mode of
	 * the ng API so the same bytes are parsed without markup. */
	espeak_ng_Synthesize(str, size + 1, 0, POS_CHARACTER, 0,
	                     espeakCHARS_UTF8, &uid, NULL);

	free(str);
	return 0;
}