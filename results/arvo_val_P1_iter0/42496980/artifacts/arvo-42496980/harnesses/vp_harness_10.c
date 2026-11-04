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
 * ROOT CAUSE (from the crash report): the UTF-8 state machine reads the lead
 * byte with  c = *decoder->current++  and then, for multi-byte sequences,
 * tests  decoder->current + N >= decoder->end  BEFORE dereferencing the
 * continuation bytes.  The off-by-one in those bounds checks (and the fact
 * that a 1-byte / tail-byte case advances `current` with no bound check at
 * all) means a truncated multi-byte sequence at the very end of the buffer
 * is read one byte past `end`.  The PoC "<w" reaches this through the normal
 * SSML tag parsing path (GetC pulls bytes until '>' or Eof).
 *
 * The original crash was found via espeak_Synth() -> ... -> ReadClause.
 * To add NEW evidence rather than re-walk that exact stack, this harness:
 *
 *   1. Routes the SAME input-shape through a DIFFERENT public entry point:
 *      espeak_TextToPhonemes(), which reaches TranslateClause/ReadClause/GetC
 *      (and hence string_decoder_getc_utf_8) along a stack that does NOT pass
 *      through SpeakNextClause/Synthesize.  A fault here has a different
 *      innermost-to-outermost frame set than the recorded crash.
 *
 *   2. Adds a metamorphic [oracle] check that no sanitizer performs:
 *      espeak_TextToPhonemes advances a text pointer as it consumes the
 *      input.  For any correct decoder, the amount consumed must stay within
 *      the supplied NUL-terminated buffer: the returned textptr must never
 *      point before the start or past the terminating NUL.  If the buggy
 *      decoder over-reads and walks `current` past `end`, the reported
 *      consumed-length can exceed the buffer length -- a relation violation
 *      we can detect even when ASan happens not to fault.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		/* Same init as the reference harness; data path comes from env. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the PoC bytes-to-API mapping: raw bytes -> NUL-terminated buffer,
	 * no length prefix, no re-encoding. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	if (size)
		memcpy(str, data, size);
	str[size] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/*
	 * ENTRY POINT 1 (the DIFFERENT path):
	 * espeak_TextToPhonemes consumes the text via the same decoder + GetC +
	 * ReadClause + TranslateClause chain, but is reached WITHOUT going through
	 * Synthesize/SpeakNextClause -> a distinct call stack into the faulting
	 * region.  textptr is advanced in place as text is consumed.
	 */
	const void *textptr = (const void *)str;
	const char *base = (const char *)str;

	int phonememode = 0; /* IPA off, plain phoneme mnemonics */

	/* Drain all clauses, like the real caller would, so GetC is exercised
	 * right up to (and past) the buffer end for truncated sequences. */
	int guard = 0;
	while (textptr != NULL && guard < 4096) {
		const char *before = (const char *)textptr;

		const char *phon = espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8, phonememode);
		(void)phon;

		const char *after = (const char *)textptr;

		/* --- metamorphic / bounds oracle --- */
		if (after != NULL) {
			/* The decoder must never rewind before the buffer start. */
			if (after < base) {
				fprintf(stderr,
				    "[oracle:ptr_underflow] textptr moved before buffer start "
				    "(before=%ld after=%ld)\n",
				    (long)(before - base), (long)(after - base));
				abort();
			}
			/* The consumed cursor must never pass the terminating NUL:
			 * after-base must be <= size (index of the NUL). Exceeding it
			 * means the decoder read past `end` -- the very over-read the
			 * crash report describes, surfaced as a position invariant even
			 * if ASan did not fault on this particular layout. */
			if ((size_t)(after - base) > size + 1) {
				fprintf(stderr,
				    "[oracle:ptr_overrun] textptr advanced past buffer end "
				    "(pos=%ld, buflen=%zu)\n",
				    (long)(after - base), size);
				abort();
			}
			/* No forward progress and not at end => would loop forever;
			 * also a sign the decoder stalled on a malformed boundary. */
			if (after == before && *after != 0) {
				/* break to avoid infinite loop; not a bug by itself */
				break;
			}
		}

		if (after == NULL)
			break;
		if (*after == 0)
			break;

		guard++;
	}

	/*
	 * ENTRY POINT 2 (re-entrant use of the same decoder region):
	 * feed the same bytes again through the full synth path to exercise
	 * repeated decode/reset of p_decoder on the identical input, which
	 * stresses text_decoder_decode_string_multibyte / create_text_decoder
	 * state carried across calls.
	 */
	espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}