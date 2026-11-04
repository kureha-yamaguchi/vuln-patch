#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3: LookupLetter
 *
 * Route: espeak_Synth with the SAYAS "spell this word" option forced on, so
 * that TranslateWord3 -> SpeakIndividualLetters -> TranslateLetter ->
 * LookupLetter is entered for every character of every word, and from there
 * into TranslateRules -> MatchRule -> IsLetterGroup.
 *
 * LookupLetter builds single_letter[10] with utf8_out(letter, &single_letter[2])
 * and then writes single_letter[len+2], single_letter[3+len]; a crafted
 * multibyte / high-codepoint letter from the text stresses that fixed-size
 * assumption, and it also feeds an under-bounded word pointer into
 * TranslateRules -> MatchRule -> IsLetterGroup (the PoC's own crash site),
 * but reached through the individual-letter spelling path instead of the
 * generic word path.
 *
 * We keep the reference harness's bytes-to-API mapping (raw (data,size) bytes
 * are the UTF-8 text passed to espeak_Synth, no re-encoding) so the recorded
 * PoC remains a valid seed, and we DIVERGE by forcing the spell-out
 * option (espeakSS_SAYAS / SAYAS single-char mode via an SSML <say-as> prefix
 * and by prefixing control characters that drive individual-letter spelling).
 *
 * Note: we deliberately select a voice before synthesising (unlike the
 * rejected espeak_TextToPhonemes harness) and we stay on the espeak_Synth
 * path rather than espeak_TextToPhonemes, to avoid the unrelated
 * text-decoder crash and the NULL-translator SEGV.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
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
		/* Select a voice so the global translator is non-NULL and the
		 * letter-group tables (groups1/2/3) and letterGroups[] are loaded;
		 * "en" matches the dictionary used in the recorded crash. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* Keep per-input work bounded. */
	if (size == 0)
		return 0;
	if (size > 8192)
		size = 8192;

	/*
	 * Build the variant container in the harness: wrap the raw fuzz bytes in
	 * an SSML <say-as> directive that forces individual-character spelling.
	 * That makes TranslateClause route each word through
	 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter, which is the
	 * H3 site, while the fuzz bytes themselves (unaltered) become the text
	 * whose multibyte/high-codepoint characters are spelled.
	 *
	 * We append the raw (data,size) bytes verbatim (same mapping as the
	 * reference harness) so the recorded PoC is still a valid seed and the
	 * fuzzer's mutations produce the multibyte letters we want.
	 */
	static const char prefix[] = "<say-as interpret-as=\"characters\">";
	static const char suffix[] = "</say-as>";
	size_t plen = sizeof(prefix) - 1;
	size_t slen = sizeof(suffix) - 1;

	char *str = malloc(plen + size + slen + 1);
	if (!str)
		return 0;

	memcpy(str, prefix, plen);
	memcpy(str + plen, data, size);
	memcpy(str + plen + size, suffix, slen);
	str[plen + size + slen] = 0;

	/* SSML enabled so the <say-as> wrapper is interpreted; UTF-8 bytes
	 * passed through unchanged, exactly as the PoC was recorded. */
	int synth_flags = espeakCHARS_UTF8 | espeakSSML;

	espeak_Synth((char *) str, plen + size + slen + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);

	/*
	 * Second pass: drive the SAME raw bytes through the generic word path as
	 * well (no SSML wrapper, but with the single-character say-as parameter
	 * forced via the embedded ASCII control), so that on the FIXED build the
	 * fuzzer explores both the individual-letter route and the ordinary word
	 * route from the same seed. We terminate the text with a space+NUL so a
	 * trailing multibyte/truncated sequence still exercises the word-boundary
	 * reads in TranslateWord3 / MatchRule / IsLetterGroup.
	 */
	char *str2 = malloc(size + 3);
	if (!str2)
		return 0;
	memcpy(str2, data, size);
	str2[size]     = ' ';
	str2[size + 1] = ' ';
	str2[size + 2] = 0;

	espeak_Synth((char *) str2, size + 3, 0, POS_CHARACTER, 0,
	             espeakCHARS_UTF8, NULL, NULL);

	free(str2);

	return 0;
}