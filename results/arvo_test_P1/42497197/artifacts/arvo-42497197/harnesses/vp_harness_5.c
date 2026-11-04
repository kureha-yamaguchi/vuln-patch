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
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

extern char *filepath;
char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	/* reuse the reference harness's data-path discovery */
	extern char *dirname(char *path);
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the reference harness's bytes-to-string mapping: copy the raw
	 * fuzz bytes into a NUL-terminated buffer, no re-encoding. This is what
	 * makes the recorded PoC a valid seed. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* NEW ROUTE: espeak_TextToPhonemes() is an uncovered public entry point
	 * that calls TranslateClause() directly (per the call graph), reaching
	 * the same TranslateRules -> MatchRule -> IsLetterGroup region as the
	 * recorded crash, but through a path no accepted harness drives.
	 *
	 * We force spell-out / character-by-character behaviour so that
	 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter ->
	 * TranslateRules is exercised (the exact frames above the fault). */
	espeak_SetParameter(espeakCAPITALS, 2, 0);   /* speak capitals per-character */
	espeak_SetParameter(espeakPUNCTUATION, 1, 0);/* spell out punctuation characters */

	/* espeak_TextToPhonemes advances textptr through the input and must be
	 * called until the text is consumed, driving multiple clauses through
	 * TranslateClause/TranslateWord for the whole payload. */
	const void *textptr = (const void *)str;
	int phonememode = 0; /* IPA off; just exercise the translation path */
	int textmode = espeakCHARS_UTF8;

	int guard = 0;
	while (textptr != NULL && *((const char *)textptr) != 0 && guard < 4096) {
		const char *phon = espeak_TextToPhonemes(&textptr, textmode, phonememode);
		(void)phon;
		guard++;
		/* if the pointer did not advance, bail to avoid an infinite loop */
		if (guard > 1 && textptr != NULL && *((const char *)textptr) == 0)
			break;
	}

	/* EXPLORE: after the direct TextToPhonemes route, also drive the same
	 * bytes once through single-character spelling via the public char API,
	 * which routes TranslateClause -> TranslateWord -> SpeakIndividualLetters
	 * for an isolated character (another way into LookupLetter/TranslateRules). */
	if (size >= 1) {
		wchar_t wc = (wchar_t)data[0];
		espeak_ng_SpeakCharacter((unsigned int)wc);
	}

	free(str);
	return 0;
}