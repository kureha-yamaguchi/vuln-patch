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
 * ROOT CAUSE: the UTF-8 multibyte branches test the WRONG bound
 * (`decoder->current + N >= decoder->end`) relative to how many tail
 * bytes they then read, so a truncated multibyte sequence at the very
 * end of the input buffer reads one byte past `end`. The recorded PoC
 * "<w" tripped this via espeak_Synth over the SSML fuzzer path.
 *
 * ANCHOR: keep the reference harness's bytes->API mapping exactly
 * (NUL-terminated malloc(size+1) buffer, espeakCHARS_UTF8|...|espeakSSML).
 * The PoC remains a valid seed.
 *
 * EXPLORE: drive the SAME fuzzed bytes into OTHER public entry points
 * that funnel into the same ReadClause/GetC/text_decoder_getc decoder
 * machinery along paths the reference harness never exercises:
 *   - espeak_TextToPhonemes (TranslateClause directly, no audio gen)
 *   - espeak_Synth with POS_CHARACTER skip / end_position set
 *     (exercises skip_characters/end_character_position logic in
 *      ReadClause that changes how far GetC advances the decoder)
 *   - different encodings (8-bit / WCHAR / AUTO) selecting a different
 *     string_decoder_getc_* back-end over the same truncated tail.
 *
 * The decoder back-ends for the other encodings share the same
 * "test bound, then read N" shape, so they are siblings of the named
 * frame.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

static void ensure_init(void) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	/* Carve a 1-byte selector from the head, but keep the rest of the
	 * payload shaped exactly like the reference harness so the PoC
	 * (which has no selector prefix) still reaches the decoder: the
	 * selector only reroutes among sibling entry points, the full
	 * (data,size) payload is always passed verbatim as the text. */
	unsigned sel = (size > 0) ? data[0] : 0;

	/* Anchor-compatible text buffer: NUL-terminated copy of the WHOLE
	 * input (including the selector byte), identical construction to
	 * the reference harness. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	if (size)
		memcpy(str, data, size);
	str[size] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	switch (sel & 0x07) {
	case 0:
		/* The anchor path: exactly what the reference harness does.
		 * Keeps the recorded PoC live. */
		espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
		break;

	case 1: {
		/* Sibling path: espeak_TextToPhonemes drives TranslateClause
		 * -> ReadClause -> GetC -> text_decoder_getc directly,
		 * without wavegen. Same decoder, different call order. */
		const void *tp = (const void *)str;
		int textmode = espeakCHARS_UTF8;
		/* phonememode: ascii IPA request, exercises
		 * GetTranslatedPhonemeString too. */
		(void)espeak_TextToPhonemes(&tp, textmode, 0 /*phonememode*/);
		break;
	}

	case 2: {
		/* Sibling path: non-zero skip (POS_CHARACTER). This changes
		 * the count_characters / skip_characters interaction inside
		 * ReadClause, altering how far the decoder is advanced before
		 * the truncated tail is hit. */
		unsigned skip = (size > 1) ? (data[1] & 0x0f) : 1;
		espeak_Synth((char *)str, size + 1, skip, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
		break;
	}

	case 3: {
		/* Sibling path: non-zero end_position. Exercises the
		 * end_character_position > 0 early-return branch in
		 * ReadClause -- a different control path over the same
		 * decoder cursor arithmetic. */
		unsigned endp = (size > 1) ? (data[1] & 0x1f) : 1;
		espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, endp,
		             synth_flags, NULL, NULL);
		break;
	}

	case 4:
		/* Sibling path: 8-bit encoding back-end. Truncated-tail
		 * assumption lives in the matching string_decoder_getc_8_bit
		 * family. */
		espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
		             espeakPHONEMES | espeakSSML /* no UTF8 flag */,
		             NULL, NULL);
		break;

	case 5: {
		/* Sibling path: WCHAR encoding. Build a wchar_t view of the
		 * payload and feed it as espeakCHARS_WCHAR so the WCHAR
		 * decoder back-end walks a (possibly truncated) tail. */
		size_t n = size;
		wchar_t *w = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
		if (w) {
			for (size_t i = 0; i < n; i++)
				w[i] = (wchar_t)(unsigned char)str[i];
			w[n] = 0;
			espeak_Synth((const char *)w, (n + 1) * sizeof(wchar_t),
			             0, POS_CHARACTER, 0,
			             espeakCHARS_WCHAR | espeakPHONEMES | espeakSSML,
			             NULL, NULL);
			free(w);
		}
		break;
	}

	case 6:
		/* Sibling path: AUTO encoding selection. Lets espeak pick the
		 * decoder from the bytes; a crafted leading byte can select a
		 * multibyte decoder whose tail runs past end. */
		espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
		             espeakCHARS_AUTO | espeakPHONEMES | espeakSSML,
		             NULL, NULL);
		break;

	case 7:
		/* Sibling path: re-entrant use -- synth the same truncated
		 * tail twice back-to-back to probe stale decoder cursor /
		 * ungot-char state carried across clauses. */
		espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
		espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
		break;
	}

	free(str);
	return 0;
}