#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stddef.h>
#include <stdio.h>

static int initialized = 0;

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

/* Minimal UTF-8 decoder: returns bytes consumed (>=1), sets *cp (0 if invalid). */
static size_t decode_utf8(const unsigned char *s, size_t n, unsigned int *cp)
{
	unsigned char c = s[0];
	if (c < 0x80) { *cp = c; return 1; }
	size_t need;
	unsigned int v;
	if ((c & 0xe0) == 0xc0) { need = 2; v = c & 0x1f; }
	else if ((c & 0xf0) == 0xe0) { need = 3; v = c & 0x0f; }
	else if ((c & 0xf8) == 0xf0) { need = 4; v = c & 0x07; }
	else { *cp = 0; return 1; }
	if (need > n) { *cp = 0; return 1; }
	for (size_t i = 1; i < need; i++) {
		if ((s[i] & 0xc0) != 0x80) { *cp = 0; return 1; }
		v = (v << 6) | (s[i] & 0x3f);
	}
	if (v > 0x10ffff) v = 0;
	*cp = v;
	return need;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_S﻿etSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Build a NUL-terminated copy of the fuzz payload, same mapping as the
	 * reference harness (raw UTF-8 bytes, no re-encoding). */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/*
	 * NEW ROUTE: drive the same bytes through espeak_TextToPhonemes().
	 *
	 * espeak_TextToPhonemes() -> espeak_ng_TextToPhonemes (internal) calls
	 * TranslateClause() directly (per the call graph:
	 *     TranslateClause: called by espeak_TextToPhonemes, SpeakNextClause)
	 * rather than through SpeakNextClause/Synthesize/Generate as the recorded
	 * PoC did. The same root-cause path TranslateClause -> TranslateWord ->
	 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter ->
	 * TranslateRules -> MatchRule -> IsLetterGroup is reachable here, but
	 * through an entry point no accepted harness exercises and skipping the
	 * audio-generation machinery entirely. This is both a distinct route into
	 * the touched region and lighter weight, so the fuzzer explores letter
	 * spelling paths faster.
	 */
	int textmode = espeakCHARS_UTF8;
	/* phonememode: bit 0 selects IPA output; low bits control separators. */
	int phonememode = (size > 0) ? (data[0] & 0x03) : 0;

	const void *tp = (const void *)str;
	const char *phonemes = espeak_TextToPhonemes(&tp, textmode, phonememode);
	(void)phonemes;

	/*
	 * Metamorphic idempotence check on the phoneme-string route.
	 * Re-translating the identical input must yield the identical phoneme
	 * string: TranslateClause/TranslateWord are deterministic for a fixed
	 * voice and fixed options. A divergence would indicate persistent state
	 * corruption (e.g. a stale static buffer or an overrun that smears across
	 * calls) in this region — a symptom a sanitizer alone may miss.
	 */
	if (phonemes != NULL) {
		char *saved = strdup(phonemes);
		if (saved) {
			const void *tp2 = (const void *)str;
			const char *phonemes2 =
			    espeak_TextToPhonemes(&tp2, textmode, phonememode);
			if (phonemes2 != NULL && strcmp(saved, phonemes2) != 0) {
				fprintf(stderr,
				    "[oracle:ttp-idempotence] phoneme output differs between identical translations\n");
				free(saved);
				free(str);
				abort();
			}
			free(saved);
		}
	}

	/*
	 * ANCHOR: also drive the recorded-PoC's original route so the seed still
	 * reproduces and the region is reached through the synthesis path. This
	 * runs after the new route so that on a fixed build the whole harness,
	 * including the TextToPhonemes exploration above, executes first.
	 */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}