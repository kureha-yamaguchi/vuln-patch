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
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern char *filepath;
char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	(void)argc;
	(void)argv;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* Mirror the reference harness setup so the recorded PoC is a valid seed. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Keep the PoC bytes-to-API mapping: the whole buffer is the NUL-terminated
	 * text, no length prefix, no re-encoding. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* NEW ROUTE: reach TranslateClause / TranslateWord / SpeakIndividualLetters /
	 * TranslateLetter / LookupLetter / TranslateRules / MatchRule / IsLetterGroup
	 * through espeak_TextToPhonemes() rather than espeak_Synth().
	 *
	 * espeak_TextToPhonemes advances *textptr clause-by-clause and returns the
	 * phonemes for each clause. We iterate over the whole input, which drives the
	 * translator through the same per-word letter-spelling path that the original
	 * crash exercised, but via a distinct public entry point and byte mapping. */

	int textmode = espeakCHARS_UTF8;

	/* Vary the phoneme output mode from the first byte so mutations explore the
	 * different phoneme-string formatting branches inside the region. */
	int phonememode = (int)(data[0] & 0x0f); /* bits 0-3 select IPA / tie chars etc. */

	const void *textptr = (const void *)str;

	int guard = 0;
	while (textptr != NULL && *((const char *)textptr) != 0 && guard < 4096) {
		const char *ph = espeak_TextToPhonemes(&textptr, textmode, phonememode);
		(void)ph;
		guard++;
		/* espeak_TextToPhonemes leaves textptr pointing past the consumed clause,
		 * or NULL when complete. The loop re-enters TranslateClause for the next
		 * clause, re-exercising the touched region re-entrantly. */
	}

	/* Also drive the same bytes through espeak_TextToPhonemes once more with the
	 * complementary (IPA) output mode, re-entering TranslateClause along the
	 * alphabet-name / letter-spelling branches. */
	{
		char *str2 = malloc(size + 1);
		if (str2) {
			memcpy(str2, data, size);
			str2[size] = 0;
			const void *tp2 = (const void *)str2;
			int g2 = 0;
			while (tp2 != NULL && *((const char *)tp2) != 0 && g2 < 4096) {
				const char *ph2 = espeak_TextToPhonemes(&tp2, textmode,
				                                        espeakPHONEMES_IPA);
				(void)ph2;
				g2++;
			}
			free(str2);
		}
	}

	free(str);
	return 0;
}