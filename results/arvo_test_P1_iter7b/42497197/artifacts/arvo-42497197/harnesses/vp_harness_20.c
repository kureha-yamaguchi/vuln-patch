#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* ensure a translator exists so we never deref a NULL translator */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* ------------------------------------------------------------------
	 * ANCHOR: preserve the reference harness's exact byte->API mapping so
	 * the recorded PoC remains a valid seed: malloc(size+1), copy, NUL,
	 * and call espeak_Synth(str, size+1, ...).
	 * ------------------------------------------------------------------ */
	{
		int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
		char *str = malloc(size + 1);
		if (!str)
			return 0;
		memcpy(str, data, size);
		str[size] = 0;
		espeak_Synth((char *) str, size + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
		free(str);
	}

	/* ------------------------------------------------------------------
	 * EXPLORE (H3 / LookupLetter): drive the SAME bytes through the
	 * individual-letter spelling path:
	 *   TranslateClause -> TranslateWord(2/3) -> SpeakIndividualLetters
	 *     -> TranslateLetter -> LookupLetter -> TranslateRules
	 *     -> MatchRule -> IsLetterGroup
	 *
	 * To reach LookupLetter we force character-by-character spelling with
	 * an SSML <say-as interpret-as="characters"> wrapper AND the capitals
	 * parameter, and we feed VALID, COMPLETE UTF-8 so we never hit the
	 * upstream input-decoder over-read (string_decoder_getc_utf_8) that is
	 * a different, out-of-scope subsystem. The letters themselves vary
	 * (ASCII + synthesized complete 2-byte UTF-8 letters) so LookupLetter's
	 * fixed single_letter[10] buffer and the letter-group reads get a wide
	 * range of inputs, while the decoder stays in bounds.
	 * ------------------------------------------------------------------ */
	if (size >= 1) {
		/* control bytes from the head select letter population behaviour */
		unsigned ctrl = data[0];

		/* Build a bounded, decoder-safe spelling payload. */
		static const char pre[]  = "<say-as interpret-as=\"characters\">";
		static const char post[] = "</say-as>";

		/* Cap the number of emitted letters so each input is cheap. */
		size_t max_letters = 64;
		if (max_letters > size) max_letters = size;

		/* worst case per letter: a complete 2-byte UTF-8 char + separator */
		size_t cap = sizeof(pre) + sizeof(post) + max_letters * 4 + 8;
		char *buf = malloc(cap);
		if (buf) {
			size_t n = 0;
			memcpy(buf + n, pre, sizeof(pre) - 1);
			n += sizeof(pre) - 1;

			for (size_t i = 0; i < max_letters; i++) {
				unsigned b = data[i];

				/* Decide, from a fuzz byte, whether to emit a plain ASCII
				 * letter or a complete multibyte (2-byte) UTF-8 letter.
				 * Either way the sequence is always well-formed so the
				 * input decoder never over-reads. */
				if ((ctrl & 1) && (b & 0x40)) {
					/* Emit a VALID 2-byte UTF-8 sequence in the Latin-1
					 * supplement / Latin Extended range (U+00C0..U+024F),
					 * which are alphabetic letters spelled individually and
					 * exercise multibyte LookupLetter/utf8_out handling. */
					unsigned cp = 0x00C0 + (b & 0x7F); /* up to U+013F */
					buf[n++] = (char)(0xC0 | (cp >> 6));
					buf[n++] = (char)(0x80 | (cp & 0x3F));
				} else {
					/* Emit a plain ASCII letter (a..z / A..Z). */
					unsigned v = b % 52;
					char c = (v < 26) ? (char)('a' + v) : (char)('A' + (v - 26));
					buf[n++] = c;
				}

				/* occasionally insert a space to split words so the
				 * per-word spelling path is re-entered repeatedly */
				if ((b & 0x20) && i + 1 < max_letters)
					buf[n++] = ' ';
			}

			memcpy(buf + n, post, sizeof(post) - 1);
			n += sizeof(post) - 1;
			buf[n] = 0;

			/* Drive the spelling path. espeakSSML enables the <say-as>
			 * wrapper; CHARS_UTF8 matches the (well-formed) content. */
			int flags = espeakCHARS_UTF8 | espeakSSML | espeakPHONEMES;
			espeak_Synth(buf, n + 1, 0, POS_CHARACTER, 0, flags, NULL, NULL);

			free(buf);
		}

		/* Also exercise the capitals-forced spelling route: raising
		 * espeakCAPITALS makes TranslateWord push individual letters even
		 * without say-as markup, a second, distinct entry into
		 * SpeakIndividualLetters -> LookupLetter. Keep content ASCII-safe. */
		if (ctrl & 2) {
			espeak_SetParameter(espeakCAPITALS, 2, 0);

			size_t m = max_letters;
			char *buf2 = malloc(m * 2 + 2);
			if (buf2) {
				size_t k = 0;
				for (size_t i = 0; i < m; i++) {
					unsigned v = data[i] % 52;
					char c = (v < 26) ? (char)('A' + v) : (char)('a' + (v - 26));
					buf2[k++] = c;
					if ((data[i] & 0x10) && i + 1 < m)
						buf2[k++] = ' ';
				}
				buf2[k] = 0;
				int flags2 = espeakCHARS_UTF8 | espeakPHONEMES;
				espeak_Synth(buf2, k + 1, 0, POS_CHARACTER, 0, flags2, NULL, NULL);
				free(buf2);
			}

			espeak_SetParameter(espeakCAPITALS, 0, 0);
		}
	}

	return 0;
}