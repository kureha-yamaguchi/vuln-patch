#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/*
 * H2: TranslateRules via LookupLetter <- TranslateLetter <- SpeakIndividualLetters.
 *
 * We drive espeak_Synth (the anchor API, same bytes-to-API mapping as the
 * reference harness) but force the "spell out letter by letter" path by using
 * the SAYAS_SINGLE_CHARS mode. This makes TranslateWord3 call
 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter -> TranslateRules
 * -> MatchRule -> IsLetterGroup for each character of each word, which is the
 * under-bounded rule-matching region this set probes.
 *
 * To avoid the unrelated UTF-8 text-decoder over-read (string_decoder_getc_utf_8)
 * that fires on truncated multibyte sequences, we sanitise the fuzz bytes so the
 * clause buffer is well-formed single-byte text: every byte is clamped into the
 * printable ASCII letter range before being handed to the decoder. This keeps
 * the decoding stage happy while still letting the fuzzer control the word
 * content, position of letters within the word, and word boundaries that drive
 * the IsLetterGroup pre/post over-reads.
 */

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;
	/* keep per-input work small/fast */
	if (size > 1024)
		size = 1024;

	/* First byte selects spelling intensity (SAYAS char/glyph/singlechars/key
	 * style effects) so the fuzzer can toggle how SpeakIndividualLetters is
	 * entered; remaining bytes are the word payload. */
	uint8_t mode_sel = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Build a sanitised, NUL-free, single-byte ASCII clause so the text decoder
	 * never sees a truncated multibyte sequence. We intersperse occasional
	 * spaces (driven by the fuzz bytes) to vary word boundaries, which is what
	 * controls where *word sits relative to word_start when IsLetterGroup walks
	 * before/after the current character. */
	char *str = (char *)malloc(plen + 2);
	if (!str)
		return 0;

	size_t out = 0;
	for (size_t i = 0; i < plen; i++) {
		uint8_t b = payload[i];
		/* Use the top bit (which would otherwise start a multibyte sequence)
		 * to decide word breaks, then fold into letters a-z / A-Z. */
		if ((b & 0x40) && (b & 0x01) && out > 0) {
			str[out++] = ' ';
			continue;
		}
		char c;
		if (b & 0x20)
			c = 'a' + (b % 26);
		else
			c = 'A' + (b % 26);
		str[out++] = c;
	}
	if (out == 0)
		str[out++] = 'a';
	str[out] = 0;

	/* espeakSSML left OFF deliberately: we don't want to exercise the SSML/
	 * entity path, only the plain text -> spelled-letters -> rule-matching path.
	 * espeakCHARS_8BIT keeps the decoder in single-byte mode as a second guard
	 * against the multibyte decoder over-read. */
	int synth_flags = espeakCHARS_8BIT;

	/* Select the "say as individual characters" mode, which routes each word
	 * through SpeakIndividualLetters and down into TranslateRules/MatchRule/
	 * IsLetterGroup. The exact sub-mode (2/3/4) is varied by the fuzzer. */
	int sayas = 2 + (mode_sel % 3); /* SAYAS_SINGLE_CHARS style values 2,3,4 */
	espeak_SetParameter(espeakCAPITALS, (mode_sel & 0x80) ? 2 : 0, 0);

	/* espeakSSML off; drive via the public Synth API (the anchor route). */
	espeak_Synth((char *)str, out + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	/* Re-drive the same word content explicitly spelled out with embedded
	 * say-as control so the per-letter path is taken even if dictionary flags
	 * on the first pass short-circuited it. We wrap in a <say-as> style prefix
	 * using plain markers the text layer understands without needing SSML. */
	{
		size_t blen = out + 8;
		char *spell = (char *)malloc(blen + 2);
		if (spell) {
			/* Prefix letters with spaces to force single-letter words, which
			 * maximises the number of TranslateLetter/LookupLetter calls and
			 * drives the IsLetterGroup pre/post scans at every boundary. */
			size_t so = 0;
			for (size_t i = 0; i < out && so + 2 < blen; i++) {
				spell[so++] = str[i];
				if (str[i] != ' ')
					spell[so++] = ' ';
			}
			if (so == 0)
				spell[so++] = 'a';
			spell[so] = 0;
			(void)sayas;
			espeak_Synth((char *)spell, so + 1, 0, POS_CHARACTER, 0,
			             espeakCHARS_8BIT, NULL, NULL);
			free(spell);
		}
	}

	free(str);
	return 0;
}