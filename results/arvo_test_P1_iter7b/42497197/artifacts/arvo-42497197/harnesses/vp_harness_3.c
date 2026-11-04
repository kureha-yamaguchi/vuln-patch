#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3 harness: LookupLetter via the individual-letter spelling path.
 *
 * Route divergence from the accepted set:
 *   - This harness drives the input through espeak_TextToPhonemes(), a
 *     public entry point NOT called by any accepted harness, which reaches
 *     TranslateClause -> TranslateWord -> ... -> SpeakIndividualLetters ->
 *     TranslateLetter -> LookupLetter directly (see call graph: espeak_TextToPhonemes
 *     calls TranslateClause).
 *   - It also sets espeakSSML off and forces the SAYAS / spell-letter path by
 *     prepending an SSML <say-as> fragment that makes the engine spell each
 *     character individually, which is exactly how TranslateLetter/LookupLetter
 *     are entered with multibyte codepoints from the text.
 *
 * Anchor: the PoC bytes are spliced in raw (UTF-8), the same bytes-to-API
 * mapping the reference harness uses (NUL-terminated string, no re-encoding),
 * so the recorded PoC remains a valid seed. We first drive the bytes through
 * the new route (espeak_TextToPhonemes), then reproduce the anchor route
 * (espeak_Synth) so that on the fixed build the whole harness runs and the
 * fuzzer explores the new route onward.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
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
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Container that forces the individual-letter spelling path.
	 * Wrapping the fuzz payload in <say-as interpret-as="characters"> makes
	 * TranslateWord3 take the spell-word branch (spell_word != 0), which calls
	 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter for each
	 * (possibly multibyte) codepoint of the payload. This is exactly the
	 * assigned H3 site, reached with text-controlled multibyte letters. */
	static const char hdr[] = "<say-as interpret-as=\"characters\">";
	static const char ftr[] = "</say-as>";
	const size_t hlen = sizeof(hdr) - 1;
	const size_t flen = sizeof(ftr) - 1;

	/* ---- Route 1 (NEW): espeak_TextToPhonemes ----
	 * This public entry is not called by any accepted harness. It feeds the
	 * same clause-processing chain that hosts LookupLetter, but via a distinct
	 * entry point and distinct option/mode set (phoneme output, not audio). */
	{
		char *buf = (char *)malloc(hlen + size + flen + 1);
		if (buf) {
			memcpy(buf, hdr, hlen);
			memcpy(buf + hlen, data, size);
			memcpy(buf + hlen + size, ftr, flen);
			buf[hlen + size + flen] = 0;

			const void *textptr = buf;
			/* textmode: UTF-8 input; phonememode: plain. SSML enabled so the
			 * <say-as> wrapper is honoured and the spell path is taken. */
			int textmode = espeakCHARS_UTF8;
			int phonememode = espeakSSML;
			/* Consume the whole buffer: loop while the API advances textptr. */
			int guard = 0;
			while (textptr != NULL && guard++ < 64) {
				const char *ph = espeak_TextToPhonemes(&textptr, textmode, phonememode);
				(void)ph;
				if (textptr == NULL)
					break;
				/* espeak_TextToPhonemes leaves textptr pointing past the
				 * consumed clause (or NULL at end). Stop if it did not advance. */
				if (textptr == (const void *)buf)
					break;
			}
			free(buf);
		}
	}

	/* ---- Route 2 (ANCHOR): espeak_Synth with the raw PoC bytes ----
	 * Same bytes-to-API mapping as the reference harness: NUL-terminated copy
	 * of (data,size), no re-encoding. This preserves the recorded PoC as a
	 * valid seed and keeps the anchor into the IsLetterGroup/LookupLetter
	 * region. We also wrap a say-as variant so the individual-letter path is
	 * exercised through the audio pipeline too. */
	{
		int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

		/* First: the raw PoC bytes, exactly as the reference harness. */
		char *str = (char *)malloc(size + 1);
		if (str) {
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			free(str);
		}

		/* Then: the spell-letter wrapped variant through the full synth path,
		 * driving multibyte letters into LookupLetter via SpeakIndividualLetters. */
		char *wbuf = (char *)malloc(hlen + size + flen + 1);
		if (wbuf) {
			memcpy(wbuf, hdr, hlen);
			memcpy(wbuf + hlen, data, size);
			memcpy(wbuf + hlen + size, ftr, flen);
			wbuf[hlen + size + flen] = 0;
			espeak_Synth((char *)wbuf, hlen + size + flen + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			free(wbuf);
		}
	}

	return 0;
}