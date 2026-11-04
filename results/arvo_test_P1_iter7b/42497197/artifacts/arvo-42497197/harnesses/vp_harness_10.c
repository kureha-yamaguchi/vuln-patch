#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3: LookupLetter (numbers.c) — single-letter spelling path.
 *
 * Route: espeak_Synth -> ... -> TranslateWord3 -> SpeakIndividualLetters ->
 *        TranslateLetter -> LookupLetter -> TranslateRules -> MatchRule ->
 *        IsLetterGroup.
 *
 * We force the "spell this word out letter-by-letter" path by prefixing the
 * fuzzed text with SSML <say-as interpret-as="characters">, which makes the
 * translator treat each character as an isolated letter and drives
 * SpeakIndividualLetters/TranslateLetter/LookupLetter for every character,
 * including multibyte/high-codepoint ones. That is the LookupLetter sibling
 * site that makes the same unbounded-length assumption about the word buffer
 * as IsLetterGroup.
 *
 * The fuzz bytes are spliced verbatim (UTF-8) into the say-as content, exactly
 * as the reference harness passes (data,size) to espeak_Synth, so the recorded
 * PoC remains a valid seed. We let libFuzzer mutate the bytes freely to produce
 * multibyte sequences that violate the LookupLetter length assumption.
 *
 * Buffer handling follows the reference harness convention but passes the TRUE
 * allocation length (content length + 1 for the NUL) to espeak_Synth so the
 * UTF-8 decoder is never told the buffer is longer than it is.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		/* Initialize library + select English voice so the dictionary /
		 * letter-group tables (groups1/2/3) are loaded and translator is
		 * non-NULL before we drive any text. */
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, filepath, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep per-input work small/bounded. */
	if (size > 8192)
		size = 8192;

	/* Build an SSML container that forces the spell-individual-letters path,
	 * which routes through TranslateLetter -> LookupLetter for each character.
	 * Splice the fuzz bytes verbatim into the character content. */
	static const char prefix[] = "<say-as interpret-as=\"characters\">";
	static const char suffix[] = "</say-as>";
	const size_t plen = sizeof(prefix) - 1;
	const size_t slen = sizeof(suffix) - 1;

	size_t total = plen + size + slen;
	char *text = (char *)malloc(total + 1);
	if (!text)
		return 0;

	memcpy(text, prefix, plen);
	if (size)
		memcpy(text + plen, data, size);
	memcpy(text + plen + size, suffix, slen);
	text[total] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakSSML;

	/* Pass the true allocation length including the terminating NUL. */
	espeak_Synth(text, total + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(text);
	return 0;
}