#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern char *filepath;
char *filepath = NULL;

int LLVMFuzzerInitialize(const int *argc, char ***argv);
int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	/* mirror reference harness data-path setup */
#if defined(__linux__) || defined(__unix__)
	extern char *dirname(char *);
	extern char *strdup(const char *);
	filepath = dirname(strdup((*argv)[0]));
#endif
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* NUL-terminated copy, same bytes-to-API mapping as the reference harness:
	   the PoC bytes become the text payload with no re-encoding. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/*
	 * NEW ROUTE: espeak_TextToPhonemes() is a public entry point that no
	 * accepted harness drives into this region. Its call chain is
	 *   espeak_TextToPhonemes -> TranslateClause -> TranslateWord2
	 *     -> TranslateWord -> TranslateWord3 -> SpeakIndividualLetters
	 *     -> TranslateLetter -> LookupLetter -> TranslateRules
	 *     -> MatchRule -> IsLetterGroup
	 * reaching the same faulting site via a distinct public API than
	 * espeak_Synth, and under a different option/mode configuration.
	 *
	 * Force character-by-character spelling so the input is funnelled
	 * through SpeakIndividualLetters / TranslateLetter / LookupLetter,
	 * which is exactly the path that leads into IsLetterGroup.
	 */

	/* SAYAS_SINGLE_CHAR style: spell everything out as individual letters. */
	espeak_SetParameter(espeakCAPITALS, 2, 0);
	espeak_SetParameter(espeakPUNCTUATION, espeakPUNCT_ALL, 0);

	const void *textptr = (const void *)str;
	int textmode = espeakCHARS_UTF8;
	/* phonememode: request IPA-ish separated output; drives the same
	   translation machinery but through the TextToPhonemes clause loop. */
	int phonememode = 0x02; /* use IPA/separator path */

	/* First pass: drive the whole buffer through the new entry point.
	   On a fixed build this runs to completion and the fuzzer gets to
	   explore the TextToPhonemes clause loop with the mutated input. */
	while (textptr != NULL) {
		const char *phons = espeak_TextToPhonemes(&textptr, textmode, phonememode);
		(void)phons;
		/* espeak_TextToPhonemes advances textptr across clauses; it sets
		   it to NULL when the text is exhausted. Guard against runaway. */
		if (phons == NULL)
			break;
	}

	/* Second pass with a different phoneme mode to exercise another
	   formatting path through the same clause translation. */
	espeak_SetParameter(espeakCAPITALS, 4, 0);
	textptr = (const void *)str;
	{
		const char *phons = espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8, 0x01);
		(void)phons;
	}

	/* reset params to avoid leaking state into later iterations */
	espeak_SetParameter(espeakCAPITALS, 0, 0);
	espeak_SetParameter(espeakPUNCTUATION, espeakPUNCT_NONE, 0);

	free(str);
	return 0;
}