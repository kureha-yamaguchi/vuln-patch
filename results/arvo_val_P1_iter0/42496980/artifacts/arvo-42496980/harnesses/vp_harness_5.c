#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow originally reported in
 * string_decoder_getc_utf_8 (src/libespeak-ng/encoding.c:539), reached from
 * ReadClause -> GetC -> text_decoder_getc.
 *
 * ROOT CAUSE (as observable in the named frames):
 *   string_decoder_getc_utf_8 reads a lead byte, then for multi-byte sequences
 *   validates "decoder->current + N >= decoder->end" BEFORE reading the tail
 *   bytes. The bound check is off-by-one (uses >= with current+N rather than
 *   accounting for the lead byte already consumed), so a truncated multi-byte
 *   UTF-8 sequence near the end of the buffer causes a read past 'end'. The
 *   recorded 2-byte PoC "<w" exercises this via the SSML '<' tag path which
 *   pulls extra characters out of GetC() past the end of the input.
 *
 * STRATEGY:
 *   The reference harness drives espeak_Synth() with espeakCHARS_UTF8 and the
 *   SSML flag — the original crash path. To add NEW evidence rather than
 *   re-find the same crash, this harness routes the SAME input shape through a
 *   DIFFERENT public entry point / mode of the SAME region:
 *
 *     espeak_TextToPhonemes()  -> TranslateClause -> ReadClause -> GetC ->
 *                                 text_decoder_getc -> string_decoder_getc_utf_8
 *
 *   espeak_TextToPhonemes reaches TranslateClause directly (per the call
 *   graph: TranslateClause is called by espeak_TextToPhonemes AND
 *   SpeakNextClause), giving a different stack-to-fault than espeak_Synth.
 *
 *   It also adds a tagged metamorphic ORACLE on text_decoder behaviour that no
 *   sanitizer performs: decoding the same byte string must not consume more
 *   bytes than the buffer holds. We observe this indirectly via the public
 *   phoneme output: feeding the exact same bytes twice through
 *   espeak_TextToPhonemes (which re-creates/reuses the decoder each call) must
 *   be deterministic. A non-deterministic result reveals a read of
 *   uninitialised / out-of-bounds memory even if ASAN happens not to fire.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

static void ensure_init(void) {
	if (!initialized) {
		/* ESPEAK_DATA_PATH may be set by the environment in OSS-Fuzz. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}
}

/* Duplicate a phoneme-string result (library returns a pointer to a static
 * buffer reused across calls, so we must copy before the next call). */
static char *dup_phonemes(const char *s) {
	if (!s)
		return NULL;
	size_t n = strlen(s);
	char *r = (char *)malloc(n + 1);
	if (!r)
		return NULL;
	memcpy(r, s, n + 1);
	return r;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	/* Keep the reference harness's bytes->API mapping: the fuzzed bytes are
	 * the text, NUL-terminated, interpreted as UTF-8. No length prefix, no
	 * re-encoding. This preserves the recorded PoC as a valid seed. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	if (size)
		memcpy(str, data, size);
	str[size] = 0;

	int textmode = espeakCHARS_UTF8;
	int phonememode = 0; /* plain phoneme mnemonics */

	/* --- Pass 1: espeak_TextToPhonemes over the whole input. --------------
	 * textptr is advanced by the library as it consumes clauses; we loop to
	 * drive every clause through TranslateClause/ReadClause/GetC, exercising
	 * the UTF-8 decoder on each clause boundary including truncated tail
	 * sequences at the very end of the buffer. */
	const void *textptr = (const void *)str;
	char *first_concat = NULL;
	size_t first_len = 0;
	int guard = 0;
	while (textptr != NULL && *((const char *)textptr) != 0 && guard++ < 4096) {
		const char *ph = espeak_TextToPhonemes(&textptr, textmode, phonememode);
		char *copy = dup_phonemes(ph);
		if (copy) {
			size_t cl = strlen(copy);
			char *grown = (char *)realloc(first_concat, first_len + cl + 1);
			if (grown) {
				first_concat = grown;
				memcpy(first_concat + first_len, copy, cl + 1);
				first_len += cl;
			}
			free(copy);
		}
		/* espeak_TextToPhonemes returns textptr==NULL when done, or advances
		 * it. If it fails to advance, bail to avoid an infinite loop. */
	}

	/* --- Pass 2: identical input, identical mode. ------------------------
	 * A correct decoder is a pure function of its input bytes; the phoneme
	 * output of the same text must be identical across runs. A mismatch means
	 * the decoder consumed bytes beyond the buffer (reading residual / OOB
	 * memory that differed between the two allocations) — the same root cause
	 * as the reported overflow, surfaced where no sanitizer would complain if
	 * the stray read happened to land in mapped memory. */
	char *str2 = (char *)malloc(size + 1);
	char *second_concat = NULL;
	size_t second_len = 0;
	if (str2) {
		if (size)
			memcpy(str2, data, size);
		str2[size] = 0;
		const void *textptr2 = (const void *)str2;
		guard = 0;
		while (textptr2 != NULL && *((const char *)textptr2) != 0 && guard++ < 4096) {
			const char *ph = espeak_TextToPhonemes(&textptr2, textmode, phonememode);
			char *copy = dup_phonemes(ph);
			if (copy) {
				size_t cl = strlen(copy);
				char *grown = (char *)realloc(second_concat, second_len + cl + 1);
				if (grown) {
					second_concat = grown;
					memcpy(second_concat + second_len, copy, cl + 1);
					second_len += cl;
				}
				free(copy);
			}
		}
	}

	if (first_concat && second_concat) {
		if (first_len != second_len ||
		    memcmp(first_concat, second_concat, first_len) != 0) {
			fprintf(stderr,
			        "[oracle:utf8-decode-nondeterministic] phoneme output "
			        "differed across identical inputs (len %zu vs %zu) — "
			        "decoder likely read past end of buffer\n",
			        first_len, second_len);
			abort();
		}
	} else if ((first_concat == NULL) != (second_concat == NULL)) {
		fprintf(stderr,
		        "[oracle:utf8-decode-nondeterministic] one pass produced "
		        "output and the other did not for identical input\n");
		abort();
	}

	free(first_concat);
	free(second_concat);
	free(str2);
	free(str);
	return 0;
}