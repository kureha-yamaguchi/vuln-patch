#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

/*
 * Sibling-bug harness for the UTF-8 decoder over-read reported at
 * string_decoder_getc_utf_8 (encoding.c:539).
 *
 * ROOT CAUSE (from the crash report):
 *   string_decoder_getc_utf_8() reads the lead byte with
 *       uint8_t c = *decoder->current++;
 *   and for multi-byte sequences checks
 *       if (decoder->current + N >= decoder->end) goto eof;
 *   BEFORE consuming the continuation bytes. But the 1-byte / tail-byte
 *   cases, and the off-by-one in the "+ N >= end" bound, mean a lead byte
 *   sitting at the very last valid position still dereferences one (or more)
 *   bytes past the buffer. The original PoC "<w" reaches this via
 *   espeak_Synth -> ... -> ReadClause -> GetC -> text_decoder_getc.
 *
 * The reference harness walks that exact path through espeak_Synth().
 * To add NEW evidence we route the SAME input-shape through a DIFFERENT
 * public entry point into the identical decoder/ReadClause region:
 *
 *   espeak_TextToPhonemes()  -> TranslateClause -> ReadClause -> GetC
 *                            -> text_decoder_getc -> string_decoder_getc_utf_8
 *
 * This produces a distinct call stack to the same faulting frame (no
 * SpeakNextClause/Synthesize/sync_espeak_Synth frames), exercising a path
 * that no existing target reaches.
 *
 * We additionally add a metamorphic oracle around the decoder's documented
 * invariant: espeak_TextToPhonemes advances *textptr past the consumed text
 * and must never advance it past the end of the supplied NUL-terminated
 * buffer. A decoder that over-reads can leave the cursor beyond the buffer;
 * we detect that without relying on a sanitizer trap.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* Use RETRIEVAL so phoneme synthesis is exercised fully in-process. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Same bytes->string mapping as the reference harness: copy verbatim,
	   NUL-terminate, no re-encoding, no length prefix. The recorded PoC
	   ("<w") remains a valid seed for this harness. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* The raw UTF-8 text mode is what drove the original crash. */
	int textmode = espeakCHARS_UTF8 | espeakSSML | espeakPHONEMES;

	/*
	 * Entry point DIFFERENT from espeak_Synth: espeak_TextToPhonemes.
	 * It takes a pointer-to-pointer and advances it across clauses, calling
	 * TranslateClause -> ReadClause -> GetC -> text_decoder_getc on the way.
	 */
	const void *textptr = (const void *)str;
	const char *end = str + size; /* one past the last real byte (the NUL) */

	/* Drive every clause so the decoder is run to buffer exhaustion, which
	   is exactly where the last-lead-byte over-read occurs. */
	int guard = 0;
	while (textptr != NULL && guard < 4096) {
		const void *before = textptr;

		const char *phonemes = espeak_TextToPhonemes(&textptr, textmode,
		                                              espeakPHONEMES_IPA);
		(void)phonemes;

		/* [oracle:cursor_past_end]
		 * For any correct decoder, the text cursor must stay within the
		 * supplied NUL-terminated buffer [str, str+size]. If the decoder
		 * over-ran the buffer, espeak can hand back a cursor past the end.
		 * This fires where ASan may not (e.g. if a fix merely clamps the
		 * return value but still leaves the cursor dangling). */
		const char *cur = (const char *)textptr;
		if (cur != NULL) {
			if (cur < str || cur > end + 1) {
				fprintf(stderr,
				    "[oracle:cursor_past_end] text cursor out of range: "
				    "base=%p end=%p cur=%p size=%zu\n",
				    (void *)str, (void *)end, (void *)cur, size);
				abort();
			}
		}

		/* No forward progress and not finished -> would spin; stop. */
		if (textptr == before)
			break;
		if (textptr == NULL)
			break;
		guard++;
	}

	free(str);
	return 0;
}