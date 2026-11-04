#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3 harness: LookupLetter / TranslateLetter route.
 *
 * Root cause under analysis: IsLetterGroup / MatchRule and the letter-spelling
 * path (LookupLetter -> TranslateRules) make unbounded assumptions about the
 * word pointer's readable bytes before/after the current character, and
 * LookupLetter builds a fixed single_letter[10] buffer from a multibyte letter
 * without bounding the length.
 *
 * Route: espeak_Synth with text containing multibyte / high-codepoint chars that
 * the library spells individually (reaching SpeakIndividualLetters ->
 * TranslateLetter -> LookupLetter -> TranslateRules -> MatchRule -> IsLetterGroup).
 *
 * We keep the reference harness's byte-to-API mapping EXACTLY for the anchor
 * (malloc(size+1), copy, NUL-terminate, espeak_Synth(str, size+1, ...)) so the
 * recorded PoC remains a valid seed. We additionally drive the parsed state into
 * the letter-spelling path by prepending a short SSML <say-as> spell wrapper
 * built IN the harness, which forces individual-letter translation for the words
 * that follow, giving the fuzzer a route into TranslateLetter/LookupLetter.
 *
 * Note on prior rejected variants: the string_decoder_getc_utf_8 over-reads were
 * a decoder-stage defect and/or harness length/termination misuse. To steer away
 * from that, we never pass a length that exceeds the allocated+NUL buffer: we
 * pass exactly the reference mapping (size+1 for a buffer of size+1 bytes that is
 * NUL terminated at [size]). The SSML-wrapped exploration call uses strlen-based
 * length so the decoder is never told the buffer is longer than it is.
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
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		/* Initialize data (sets the global translator via the "en" default). */
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Ensure a voice is actually selected so letter-spelling tables exist. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	if (size == 0)
		return 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/*
	 * ---- EXPLORATION CALL (new route into the region) ----
	 *
	 * Build an SSML container IN the harness that forces individual-letter
	 * spelling of the fuzzed bytes, driving TranslateWord3 ->
	 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter ->
	 * TranslateRules on multibyte content. This takes the H3 route the plain
	 * anchor call does not necessarily take.
	 *
	 * The payload is embedded between <say-as interpret-as="characters"> tags.
	 * We only copy printable-ish bytes but keep high bytes (>=0x80) intact so
	 * multibyte UTF-8 letters reach LookupLetter. We DO NOT truncate multibyte
	 * sequences at the buffer end: we drop any trailing bytes that would form an
	 * incomplete UTF-8 tail, so the decoder is never handed a dangling lead byte
	 * at the terminator.
	 */
	{
		static const char pre[]  = "<say-as interpret-as=\"characters\">";
		static const char post[] = "</say-as>";
		size_t prelen = sizeof(pre) - 1;
		size_t postlen = sizeof(post) - 1;

		/* Sanitize payload: strip '<' and '&' so our SSML tags stay well-formed,
		 * but keep high bytes for multibyte letters. */
		char *payload = (char *)malloc(size);
		size_t plen = 0;
		if (payload) {
			for (size_t i = 0; i < size; i++) {
				unsigned char c = data[i];
				if (c == '<' || c == '&' || c == 0)
					continue;
				payload[plen++] = (char)c;
			}

			/* Trim any trailing incomplete UTF-8 multibyte sequence so the
			 * decoder never scans past a lead byte at the end. */
			while (plen > 0) {
				unsigned char last = (unsigned char)payload[plen - 1];
				if (last < 0x80) break;            /* ASCII tail, fine */
				if ((last & 0xC0) == 0xC0) {        /* lead byte with no body */
					plen--;
					break;
				}
				/* continuation byte: look back for its lead */
				size_t j = plen;
				size_t cont = 0;
				while (j > 0 && ((unsigned char)payload[j - 1] & 0xC0) == 0x80) {
					j--; cont++;
				}
				if (j == 0) { plen = 0; break; }
				unsigned char lead = (unsigned char)payload[j - 1];
				size_t need;
				if      ((lead & 0xE0) == 0xC0) need = 2;
				else if ((lead & 0xF0) == 0xE0) need = 3;
				else if ((lead & 0xF8) == 0xF0) need = 4;
				else need = 1;
				if (cont + 1 >= need) break;        /* complete */
				plen = j - 1;                       /* drop incomplete sequence */
			}

			size_t total = prelen + plen + postlen;
			char *ssml = (char *)malloc(total + 1);
			if (ssml) {
				memcpy(ssml, pre, prelen);
				memcpy(ssml + prelen, payload, plen);
				memcpy(ssml + prelen + plen, post, postlen);
				ssml[total] = 0;

				/* Length passed is strlen(ssml)+1 == total+1 == allocated size. */
				espeak_Synth((char *)ssml, strlen(ssml) + 1, 0,
				             POS_CHARACTER, 0, synth_flags, NULL, NULL);
				free(ssml);
			}
			free(payload);
		}
	}

	/*
	 * ---- ANCHOR CALL ----
	 * Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
	 * PoC remains a valid seed and reproduces the original route.
	 */
	{
		char *str = (char *)malloc(size + 1);
		if (str) {
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			free(str);
		}
	}

	return 0;
}