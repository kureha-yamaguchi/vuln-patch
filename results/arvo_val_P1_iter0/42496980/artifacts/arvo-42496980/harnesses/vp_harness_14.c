#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

/*
 * Sibling-bug harness for the UTF-8 decoder heap-buffer-overflow in
 * string_decoder_getc_utf_8 (encoding.c).
 *
 * ROOT CAUSE (from the crash report): the multibyte UTF-8 decode path reads
 * one or more "tail" bytes after a lead byte. Its end-of-buffer guards use
 *     decoder->current + N >= decoder->end
 * which is off-by-one for the way current is post-incremented, and the decoder
 * was handed a buffer whose length it inferred itself (strlen/terminator based)
 * rather than from the caller-provided size. A lead byte at (or near) the end
 * of the text therefore causes a read one past the allocation.
 *
 * The ORIGINAL path reaches this through espeak_Synth() with UTF-8 flags, which
 * the seed PoC "<w" drives. To add NEW evidence we deliberately route the SAME
 * input shape through a DIFFERENT public entry point:
 *
 *     espeak_TextToPhonemes()  -> TranslateClause -> ReadClause -> GetC
 *                              -> text_decoder_getc -> string_decoder_getc_utf_8
 *
 * This is a distinct caller of TranslateClause (per the call graph:
 * TranslateClause is called by espeak_TextToPhonemes AND SpeakNextClause),
 * so the stack to the faulting frame differs from the recorded crash.
 *
 * We additionally add a metamorphic / consistency oracle around the decoder's
 * own contract: for a text that is pure ASCII (all bytes < 0x80, no SSML/markup
 * metacharacters), decoding must never fail and must be independent of a
 * harmless trailing NUL or trailing-space — i.e. equivalent inputs must produce
 * equal phoneme strings. A divergence here would indicate the decoder consumed
 * memory past the intended text boundary (the same root cause, observed without
 * a sanitizer trap).
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

static void ensure_init(void) {
	if (!initialized) {
		/* Rely on ESPEAK_DATA_PATH being discoverable the same way the
		 * reference harness does; fall back to default search. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}
}

/* Duplicate a phoneme string returned by espeak_TextToPhonemes (library owns
 * the storage; copy before the next call clobbers it). */
static char *dup_phonemes(const char *s) {
	if (!s) return NULL;
	size_t n = strlen(s);
	char *r = malloc(n + 1);
	if (r) memcpy(r, s, n + 1);
	return r;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	/* Keep the reference harness's bytes->API mapping: NUL-terminated copy of
	 * the raw fuzz bytes, no re-encoding, no length prefix. */
	char *str = malloc(size + 1);
	if (!str) return 0;
	memcpy(str, data, size);
	str[size] = 0;

	int phoneme_flags = 0;        /* IPA off, plain phoneme string */
	int textmode = espeakCHARS_UTF8 | espeakSSML | espeakPHONEMES;

	/* --- Primary divergent path: espeak_TextToPhonemes ---
	 * textptr is advanced by the call; it walks the text decoder clause by
	 * clause, reaching string_decoder_getc_utf_8 through a caller the existing
	 * target set never exercises. */
	{
		const void *textptr = (const void *)str;
		/* Loop over clauses so a lead byte landing on a later clause boundary
		 * is also exercised. */
		int guard = 0;
		while (textptr != NULL && *((const char *)textptr) != 0 && guard < 64) {
			const char *ph = espeak_TextToPhonemes(&textptr, textmode, phoneme_flags);
			(void)ph;
			guard++;
		}
	}

	/* --- Metamorphic oracle ---
	 * Only for "quiet" inputs: pure ASCII, no bytes the SSML/clause machinery
	 * treats specially, non-empty. For such inputs, appending a trailing space
	 * must not change the sequence of produced phonemes for the leading text.
	 * A difference implies the decoder's end-of-buffer handling let it read
	 * into (or past) bytes it should not have — the sibling of the reported
	 * overflow, caught without a crash. */
	if (size > 0 && size < 48) {
		int quiet = 1;
		for (size_t i = 0; i < size; i++) {
			unsigned char c = data[i];
			if (c >= 0x80 || c == '<' || c == '&' || c == '>' ||
			    c == 0 || c == '\n' || c == '\r') {
				quiet = 0;
				break;
			}
			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) {
				/* restrict to letters to keep clause segmentation stable */
				quiet = 0;
				break;
			}
		}

		if (quiet) {
			/* Variant A: exact bytes. */
			char *a_copy = malloc(size + 1);
			/* Variant B: same bytes followed by a space (equivalent leading
			 * token for phonemisation purposes). */
			char *b_copy = malloc(size + 2);
			if (a_copy && b_copy) {
				memcpy(a_copy, data, size); a_copy[size] = 0;
				memcpy(b_copy, data, size); b_copy[size] = ' '; b_copy[size + 1] = 0;

				const void *pa = (const void *)a_copy;
				char *pha = dup_phonemes(
				    espeak_TextToPhonemes(&pa, textmode, phoneme_flags));

				const void *pb = (const void *)b_copy;
				char *phb = dup_phonemes(
				    espeak_TextToPhonemes(&pb, textmode, phoneme_flags));

				if (pha && phb) {
					/* The leading word's phonemes must be a prefix-equal
					 * result. Trailing whitespace only adds a clause break,
					 * never changes the first token's transcription. */
					if (strcmp(pha, phb) != 0) {
						fprintf(stderr,
						    "[oracle:utf8_trailing_ws] phoneme output differs "
						    "for text vs text+space: '%s' != '%s'\n",
						    pha, phb);
						fflush(stderr);
						free(pha); free(phb);
						free(a_copy); free(b_copy);
						free(str);
						abort();
					}
				}
				free(pha);
				free(phb);
			}
			free(a_copy);
			free(b_copy);
		}
	}

	free(str);
	return 0;
}