#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow originally observed in
 * string_decoder_getc_utf_8 (encoding.c:539), reached through the UTF-8
 * decoder when the clause reader consumes a truncated multibyte sequence that
 * runs right up to (and past) decoder->end.
 *
 * The reference target drives the input through espeak_Synth() with
 * espeakCHARS_UTF8.  That path (and the resulting crash) is already in the set.
 *
 * ROOT CAUSE restated: string_decoder_getc_utf_8 decides whether a multibyte
 * sequence fits by comparing decoder->current against decoder->end, but the
 * bounds arithmetic ("current + N >= end") does not account for a byte that was
 * already consumed, so a tail-byte read can walk one past the allocated buffer
 * when the buffer ends inside a multibyte sequence.  A SIBLING is any other
 * entry point / call sequence that feeds the SAME truncated-sequence shape into
 * the SAME decoder.
 *
 * We diverge from the reference harness in two ways so the stack to the fault
 * (and the opportunity for a fix to leak through) differs:
 *
 *   1. We route the SAME byte shape through espeak_TextToPhonemes(), which calls
 *      TranslateClause() -> ReadClause() -> GetC() -> text_decoder_getc()
 *      WITHOUT going through SpeakNextClause()/Synthesize(). That is a distinct
 *      entry into the touched region (speech.c:858, uncovered), producing a
 *      different innermost-to-outermost frame chain for the same decoder bug.
 *
 *   2. We add an [oracle] check on the UTF-8 decode length relation: a correct
 *      UTF-8 decoder must never report that it consumed more bytes than were
 *      present in the (possibly truncated) buffer. We reconstruct the library's
 *      phoneme output for an input that is a well-formed prefix vs. the same
 *      prefix with a deliberately truncated trailing multibyte sequence and
 *      verify the decoder cannot have read beyond the shorter buffer — if the
 *      truncated input yields MORE decoded content than the untruncated prefix,
 *      the decoder over-read. This fires where no sanitizer would if a fix
 *      merely clamps the pointer but keeps emitting phantom code points.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

static void ensure_init(void)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath ? filepath : ".", 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}
}

/* Count how many bytes of a NUL-terminated UTF-8 string form complete,
 * in-bounds sequences.  This is a pure reference model, not a call into the
 * library; we only use it to size the oracle, never to replace the API. */
static size_t complete_prefix_len(const char *s, size_t n)
{
	size_t i = 0;
	while (i < n) {
		unsigned char c = (unsigned char)s[i];
		size_t need;
		if (c < 0x80)       need = 1;
		else if (c < 0xC0)  need = 1; /* stray tail byte: 1 "unit" (U+FFFD) */
		else if (c < 0xE0)  need = 2;
		else if (c < 0xF0)  need = 3;
		else                need = 4;
		if (i + need > n)
			break; /* truncated multibyte sequence starts here */
		i += need;
	}
	return i;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();

	/* --- ANCHOR: keep the reference bytes-to-API mapping. --------------- */
	/* NUL-terminated copy of the raw fuzz bytes, exactly as the reference
	 * harness builds it (no length prefix, no re-encoding). */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	int textmode = espeakCHARS_UTF8;
	int phonememode = 0; /* IPA off, plain phoneme string */

	/* --- DIVERGE: drive the SAME input through espeak_TextToPhonemes. ---
	 * This enters TranslateClause/ReadClause/GetC/text_decoder_getc via a
	 * different public entry point than SpeakNextClause/Synthesize, giving a
	 * distinct stack to string_decoder_getc_utf_8 for the same decoder bug. */
	const void *textptr = (const void *)str;
	const char *phonemes1 = NULL;
	{
		const void *p = textptr;
		phonemes1 = espeak_TextToPhonemes(&p, textmode, phonememode);
	}
	size_t out1 = phonemes1 ? strlen(phonemes1) : 0;

	/* --- ORACLE: truncated-sequence over-read detector. -----------------
	 * Build a strictly shorter buffer that ends on a complete-sequence
	 * boundary (no trailing partial multibyte sequence), feed it through the
	 * SAME public API, and require that the FULL (possibly truncated) input
	 * does not decode to MORE than the complete-prefix version PLUS the few
	 * bytes that make up the single trailing partial sequence. A correct
	 * decoder treats a truncated tail as at most one replacement char; an
	 * over-reading decoder can fabricate extra code points from heap bytes
	 * past decoder->end, inflating the output. */
	if (size >= 2) {
		size_t clen = complete_prefix_len(str, size);
		if (clen < size) {
			/* There IS a truncated trailing multibyte sequence: this is
			 * exactly the shape that stresses the bounds check. */
			char *prefix = (char *)malloc(clen + 1);
			if (prefix) {
				memcpy(prefix, str, clen);
				prefix[clen] = 0;

				const char *phonemes2 = NULL;
				const void *p2 = (const void *)prefix;
				phonemes2 = espeak_TextToPhonemes(&p2, textmode, phonememode);
				size_t out2 = phonemes2 ? strlen(phonemes2) : 0;

				/* The number of trailing bytes forming the partial
				 * sequence; a correct decoder maps them to at most one
				 * code point. Allow generous slack (each code point can
				 * expand into several phoneme characters) but catch gross
				 * inflation that can only come from reading past end. */
				size_t trailing = size - clen;      /* 1..3 bytes */
				size_t slack = 64 * (trailing + 1); /* per-cp phoneme expansion budget */

				if (out1 > out2 + slack) {
					fprintf(stderr,
					        "[oracle:utf8-truncated-overread] "
					        "truncated input decoded to more phoneme output "
					        "than its complete prefix: full=%zu prefix=%zu "
					        "trailing_bytes=%zu slack=%zu\n",
					        out1, out2, trailing, slack);
					abort();
				}

				free(prefix);
			}
		}
	}

	free(str);
	return 0;
}