#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in
 * string_decoder_getc_utf_8 (src/libespeak-ng/encoding.c:539).
 *
 * ROOT CAUSE (as read from the crash report): the multi-byte UTF-8
 * decoder, after reading the lead byte with `*decoder->current++`,
 * decides whether it may read the tail byte(s) using a bounds test like
 *     if (decoder->current + 1 >= decoder->end) goto eof;   (2-byte case)
 * This test is off by the width of the sequence vs. the number of tail
 * bytes actually consumed. For a short buffer whose last byte is a
 * multi-byte lead (e.g. 0xC?/0xD?/0xE?/0xF?), the decoder walks past
 * `decoder->end` and reads one byte of heap it does not own. The PoC
 * "<w" is 2 bytes; the fault is in the generic multibyte path reached
 * from text_decoder_getc.
 *
 * A SIBLING is any other way to drive that same decoder past its
 * buffer end: the same truncated-lead-byte shape, fed through a
 * DIFFERENT public entry point than espeak_Synth's synth path, so that
 * the stack to the fault differs.
 *
 * This harness keeps the exact bytes-to-API mapping of the reference
 * harness (NUL-terminated copy of (data,size), espeakCHARS_UTF8), so
 * the recorded PoC remains a valid seed, but routes the input through
 * espeak_TextToPhonemes() (which calls TranslateClause -> ReadClause
 * -> GetC -> text_decoder_getc -> string_decoder_getc_utf_8 along a
 * path that espeak_Synth does not: espeak_TextToPhonemes is a distinct
 * caller of TranslateClause in the call graph). We also exercise the
 * single-character and key entry points with the raw trailing bytes.
 *
 * Additionally, an [oracle] check: text_decoder_getc must never read
 * memory beyond the buffer we handed the library. We cannot observe the
 * decoder's internal pointer, but we CAN place the fuzzed text inside a
 * tightly-sized malloc buffer and let ASan catch any over-read; and we
 * add a metamorphic check that phonemizing text with and without a
 * trailing NUL-padding region yields the same leading phoneme output
 * (an over-read past the logical end would otherwise let trailing heap
 * bytes influence the result).
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

static void ensure_init(void) {
	if (!initialized) {
		/* ESPEAK_DATA_PATH is set by the OSS-Fuzz build environment for
		 * the reference harness; rely on espeak's default search if not. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	/* Keep the reference mapping: NUL-terminated UTF-8 copy of the input.
	 * Allocate exactly size+1 so ASan red-zones sit immediately after the
	 * logical text -- any decoder over-read past the NUL terminator is a
	 * heap-buffer-overflow the sanitizer will catch. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	const int phon_flags = espeakCHARS_UTF8 | espeakSSML | espeakPHONEMES;

	/* --- Entry point A: espeak_TextToPhonemes ---------------------------
	 * Distinct caller of TranslateClause (speech.c:858) that the original
	 * synth path does not use. Drives the SAME truncated multibyte lead
	 * byte through GetC -> text_decoder_getc -> string_decoder_getc_utf_8
	 * via a different stack. textptr is advanced by the call. */
	{
		const void *textptr = (const void *)str;
		/* Loop until the whole text is consumed (TextToPhonemes returns
		 * clause by clause, advancing textptr). Bound iterations. */
		int guard = 0;
		const char *phon_a = NULL;
		while (textptr != NULL && guard++ < 64) {
			phon_a = espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8,
			                               espeakPHONEMES_IPA);
			if (phon_a == NULL)
				break;
			if (textptr == NULL)
				break;
		}
		(void)phon_a;
	}

	/* --- Metamorphic / oracle: padded vs. unpadded text -----------------
	 * Phonemizing the same logical text should not depend on heap bytes
	 * that lie beyond its NUL terminator. If string_decoder_getc_utf_8
	 * over-reads a truncated trailing lead byte, the padded and unpadded
	 * copies can diverge. Compare the first clause's phoneme string. */
	if (size > 0) {
		/* Unpadded copy (fresh, tight buffer). */
		char *a = (char *)malloc(size + 1);
		/* Padded copy: same text, extra well-defined 0 bytes after the
		 * terminator so a short over-read stays inside allocated memory
		 * AND reads deterministic zeros. */
		char *b = (char *)malloc(size + 1 + 8);
		if (a && b) {
			memcpy(a, data, size); a[size] = 0;
			memcpy(b, data, size); memset(b + size, 0, 9);

			const void *ta = (const void *)a;
			const void *tb = (const void *)b;
			const char *pa = espeak_TextToPhonemes(&ta, espeakCHARS_UTF8,
			                                        espeakPHONEMES_IPA);
			const char *pb = espeak_TextToPhonemes(&tb, espeakCHARS_UTF8,
			                                        espeakPHONEMES_IPA);
			if (pa != NULL && pb != NULL) {
				if (strcmp(pa, pb) != 0) {
					fprintf(stderr,
					    "[oracle:decoder-overread] phonemes depend on "
					    "bytes past NUL terminator: '%s' vs '%s'\n",
					    pa, pb);
					/* A correct decoder stops at the logical end; a
					 * divergence here means it consumed out-of-bounds
					 * trailing bytes (the sibling of the reported OOB). */
					abort();
				}
			}
		}
		free(a);
		free(b);
	}

	/* --- Entry point B: synth path with end_position set ----------------
	 * Same input shape, but through espeak_Synth with a non-zero
	 * character range. This exercises the skip/end-character bookkeeping
	 * in sync_espeak_Synth/ReadClause that interacts with count_characters
	 * while the decoder walks multibyte sequences -- a different
	 * call-order into the same region. */
	{
		unsigned int endpos = (size > 0) ? (unsigned int)data[0] : 0;
		espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, endpos,
		             phon_flags, NULL, NULL);
	}

	/* --- Entry point C: single-character key/char path ------------------
	 * Feed the last byte of the input as a standalone character/key so a
	 * lone truncated UTF-8 lead byte is handed to the decoder in
	 * isolation (sync_espeak_Char / sync_espeak_Key feed Synthesize with
	 * a tiny buffer). This is the extreme truncation case of the root
	 * cause. */
	if (size > 0) {
		char one[2];
		one[0] = (char)data[size - 1];
		one[1] = 0;
		/* espeak_Char expects a wchar; espeak_Key expects a string. Use
		 * the string key path which reaches ReadClause via Synthesize. */
		espeak_Key(one);

		wchar_t wc = (wchar_t)(unsigned char)data[size - 1];
		espeak_Char(wc);
	}

	free(str);
	return 0;
}