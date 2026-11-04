#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

/*
 * Sibling-bug harness for the global-buffer-overflow in IsLetterGroup
 * (src/libespeak-ng/dictionary.c:714), reached via:
 *   TranslateRules -> MatchRule -> IsLetterGroup
 * driven from LookupLetter / TranslateLetter / SpeakIndividualLetters.
 *
 * Root cause: IsLetterGroup walks a letterGroups[] template and, for the
 * pre-rule case, computes  w = word - len + 1  and then reads *w without a
 * lower bound check on how far before 'word' it may step. When the word
 * being spelled out letter-by-letter is short (or sits near the start of the
 * single_letter[] / spelling buffer in LookupLetter), the backwards scan
 * runs off the front of the buffer -> OOB READ of size 1.
 *
 * The crash is reached only when a word is translated as INDIVIDUAL LETTERS
 * (SpeakIndividualLetters -> TranslateLetter -> LookupLetter -> TranslateRules).
 * The reference ssml-fuzzer drives espeak_Synth generically; to bias toward
 * the spell-out path we:
 *   - keep the PoC byte->string mapping intact (anchor), and
 *   - additionally drive the same bytes through espeak_SetParameter /
 *     espeak_TextToPhonemes with character-spelling modes so the parsed
 *     state flows into the letter-by-letter translation routines along
 *     routes the generic target does not take.
 *
 * This preserves the recorded PoC as a valid seed (first call is the plain
 * espeak_Synth with the fuzzed bytes, exactly like the reference harness)
 * while opening sibling routes into TranslateRules/LookupLetter.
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
	(void)argc;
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

	/* Copy the fuzz bytes into a NUL-terminated buffer, same mapping as the
	 * reference harness: the raw bytes ARE the text, no length prefix, no
	 * re-encoding. This keeps the recorded PoC valid as a seed. */
	char *str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* ---- Anchor: the exact call the PoC was shaped for. ----
	 * espeak_Synth -> sync_espeak_Synth -> Synthesize -> SpeakNextClause ->
	 * TranslateClause -> ... -> TranslateWord3 -> SpeakIndividualLetters ->
	 * TranslateLetter -> LookupLetter -> TranslateRules -> MatchRule ->
	 * IsLetterGroup.
	 */
	espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	/* ---- Explore route 1: force character-by-character spelling. ----
	 * Setting espeakCAPITALS / SPELLING parameters pushes more words through
	 * the SpeakIndividualLetters -> TranslateLetter -> LookupLetter path,
	 * which is exactly the call chain that feeds the vulnerable backward
	 * scan in IsLetterGroup. Re-speaking the same bytes under this mode
	 * drives the same parsed input deeper into the under-fuzzed region. */
	espeak_SetParameter(espeakCAPITALS, 2, 0); /* spell capitals */
	espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);
	espeak_SetParameter(espeakCAPITALS, 0, 0); /* restore */

	/* ---- Explore route 2: TranslateClause via espeak_TextToPhonemes. ----
	 * This is a distinct public entry (espeak_TextToPhonemes ->
	 * TranslateClause) that reaches the same translate/letter machinery
	 * without going through the audio Synthesize loop. It gives the fuzzer
	 * a second, shorter path into TranslateRules/MatchRule/IsLetterGroup.
	 *
	 * textptr is advanced by the call; loop a bounded number of times so a
	 * multi-clause PoC is fully consumed, then stop. */
	{
		const char *tp = str;
		const void *textptr = (const void *)tp;
		int guard = 0;
		while (textptr != NULL && *(const char *)textptr != 0 && guard++ < 64) {
			/* IPA output, UTF-8 input */
			(void)espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8,
			                            espeakPHONEMES_IPA);
		}
	}

	/* ---- Explore route 3: single-character key/char entry. ----
	 * espeak_Char drives sync_espeak_Char -> TranslateClause for an
	 * isolated character, which is the minimal-length letter case most
	 * likely to make IsLetterGroup's  w = word - len + 1  underflow. Feed
	 * the first few fuzzed code units as individual characters. */
	{
		size_t i;
		for (i = 0; i + 1 < size && i < 16; i += 2) {
			wchar_t ch = (wchar_t)((data[i] << 8) | data[i + 1]);
			if (ch == 0)
				continue;
			espeak_Char(ch);
		}
	}

	free(str);
	return 0;
}