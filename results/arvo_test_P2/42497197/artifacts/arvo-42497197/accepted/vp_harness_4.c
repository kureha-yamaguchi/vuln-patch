#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the reference harness's bytes-to-API mapping: NUL-terminated
	 * copy of the raw input, no length prefix, no re-encoding. This is
	 * what makes the recorded PoC a valid seed. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* NEW ROUTE: espeak_TextToPhonemes drives TranslateClause directly
	 * (no existing accepted harness calls it into this region on this
	 * corpus). It reaches TranslateWord -> TranslateWord3 ->
	 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter ->
	 * TranslateRules -> MatchRule -> IsLetterGroup, but via the
	 * phoneme-string path rather than the audio Synthesize/SpeakNextClause
	 * path, so on the fixed build the fuzzer explores this entry point
	 * from scratch. */
	const void *textptr = (const void *)str;
	int textmode = espeakCHARS_UTF8;

	/* Iterate across clauses the way espeak_TextToPhonemes advances its
	 * text pointer, exercising repeated re-entry into TranslateClause for
	 * the same parsed input. Try multiple phoneme output modes to vary the
	 * work done inside the region. */
	int phonememodes[] = { 0, 1, 2, 3 };
	for (unsigned m = 0; m < sizeof(phonememodes)/sizeof(phonememodes[0]); m++) {
		/* Reset the text pointer for each mode. */
		char *buf2 = malloc(size + 1);
		if (!buf2)
			break;
		memcpy(buf2, data, size);
		buf2[size] = 0;

		const void *tp = (const void *)buf2;
		const char *prev = NULL;
		int guard = 0;
		while (tp != NULL && ((const char *)tp)[0] != 0 && guard < 64) {
			const void *before = tp;
			const char *phon = espeak_TextToPhonemes(&tp, textmode, phonememodes[m]);
			(void) phon;
			/* Prevent an infinite loop if the pointer does not advance. */
			if (tp == before)
				break;
			prev = (const char *)tp;
			(void) prev;
			guard++;
		}
		free(buf2);
	}

	/* Also drive the original synth path once so the anchored call still
	 * reproduces on the vulnerable build if this input triggers it. */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}