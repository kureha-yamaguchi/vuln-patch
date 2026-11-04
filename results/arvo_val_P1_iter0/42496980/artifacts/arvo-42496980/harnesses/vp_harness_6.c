#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>

/*
 * Sibling-bug probe for the UTF-8 decoder heap-buffer-overflow reported in
 * string_decoder_getc_utf_8() (encoding.c:539), reached via the GetC ->
 * text_decoder_getc -> string_decoder_getc_utf_8 chain.
 *
 * ROOT CAUSE (from the crash report): the multibyte UTF-8 branches in
 * string_decoder_getc_utf_8 read one or more *continuation* bytes after the
 * lead byte, but the bounds guards
 *     if (decoder->current + 1 >= decoder->end) goto eof;   // 2-byte
 *     if (decoder->current + 2 >= decoder->end) goto eof;   // 3-byte
 *     if (decoder->current + 3 >= decoder->end) goto eof;   // 4-byte
 * are off by one relative to how many bytes are actually consumed: a lead byte
 * sitting right before 'end' still falls through and dereferences past the
 * buffer. The PoC "<w" exercises the SSML/'<' path where a lead byte lands at
 * the tail of the clause buffer.
 *
 * This set already found the crash through the DEFAULT entry
 * (espeak_Synth with espeakSSML | espeakPHONEMES on a UTF-8 string). To add
 * new evidence we drive the SAME input shape into the SAME decoder region
 * through a DIFFERENT public entry point and a DIFFERENT call order:
 *
 *   1) espeak_TextToPhonemes() — this calls TranslateClause directly (per the
 *      static call graph: "TranslateClause called by espeak_TextToPhonemes,
 *      SpeakNextClause") rather than through SpeakNextClause/Synthesize, so the
 *      stack into string_decoder_getc_utf_8 differs from the recorded crash.
 *
 *   2) We also flip the SSML/PHONEMES mode bits and vary the encoding/
 *      position parameters so the decoder is set up along paths the original
 *      harness never used.
 *
 * In addition we add a metamorphic oracle that no sanitizer performs:
 * espeak_TextToPhonemes advances *textptr through the buffer. For any correct
 * implementation the returned text pointer must stay within the input buffer
 * [base, base+len] — never before the start and never past the NUL terminator.
 * A decoder that runs 'current' past 'end' (the very defect behind this bug)
 * can surface here as an out-of-range advanced pointer even when ASan does not
 * catch the stray read. We report that as [oracle:textptr_range].
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

static void ensure_init(void) {
	if (!initialized) {
		/* ESPEAK_DATA_PATH may be set by the build harness environment; if not,
		   espeak_Initialize falls back to the compiled-in default path. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	/* Build a NUL-terminated copy, exactly like the reference harness maps
	   bytes -> API: raw (data,size) with a trailing NUL, no re-encoding.
	   This keeps the recorded PoC "<w" valid as a seed. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	if (size)
		memcpy(str, data, size);
	str[size] = 0;

	/* Derive a couple of mode selectors from the first byte so the fuzzer can
	   explore all mode combinations while the payload remains the PoC shape.
	   We do NOT consume the byte out of the string: the string passed to the
	   API stays the full (data,size) payload so the PoC path is preserved. */
	unsigned char sel = size ? data[0] : 0;

	int phonememode = (sel & 1) ? espeakPHONEMES_IPA : 0;
	/* textmode: espeakCHARS_UTF8 keeps parity with the UTF-8 decoder bug. */
	int textmode = espeakCHARS_UTF8;
	if (sel & 2) textmode |= espeakSSML;
	if (sel & 4) textmode |= espeakPHONEMES;

	/* ---- Route 1: espeak_TextToPhonemes (TranslateClause direct path) ---- */
	{
		const char *base = str;
		const void *textptr = (const void *)base;

		/* Drain the whole input through TextToPhonemes; this drives GetC ->
		   text_decoder_getc -> string_decoder_getc_utf_8 repeatedly along a
		   path distinct from the Synth stack. */
		int guard = 0;
		while (textptr != NULL && guard++ < 4096) {
			const void *before = textptr;
			const char *phon = espeak_TextToPhonemes(&textptr, textmode, phonememode);
			(void)phon;

			/* Metamorphic / range oracle on the advanced text pointer. */
			if (textptr != NULL) {
				const char *cur = (const char *)textptr;
				if (cur < base || cur > base + size + 1) {
					fprintf(stderr,
						"[oracle:textptr_range] espeak_TextToPhonemes advanced "
						"textptr outside input buffer: base=%p cur=%p end=%p\n",
						(const void *)base, (const void *)cur,
						(const void *)(base + size + 1));
					abort();
				}
				/* Must make forward progress or terminate; detect a pointer
				   that neither advanced nor cleared (would spin the decoder). */
				if (textptr == before) {
					/* No progress but not finished: treat as exhausted to avoid
					   an infinite loop; this is not a bug, just loop control. */
					break;
				}
			}
		}
	}

	/* ---- Route 2: full synth with a mode combination differing from the
	   original harness, re-entering the same decoder region through the
	   SpeakNextClause/Synthesize stack but with flipped flags/position. ---- */
	{
		int synth_flags = textmode | phonememode;
		unsigned int pos = (sel & 8) ? 1u : 0u;
		espeak_POSITION_TYPE pt = (sel & 16) ? POS_WORD : POS_CHARACTER;
		espeak_Synth((const char *)str, size + 1, pos, pt, 0,
		             synth_flags, NULL, NULL);
	}

	free(str);
	return 0;
}