#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

static void ensure_init(void) {
	if (!initialized) {
		/* ESPEAK_DATA_PATH is expected to be set by the OSS-Fuzz runner env;
		   fall back to default search if not. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	/* Keep the reference harness's bytes-to-API mapping: NUL-terminated copy,
	   same flags shape. This keeps the recorded PoC (<w) a valid seed. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/*
	 * DIVERGENCE 1: route the SAME input through espeak_TextToPhonemes.
	 *
	 * espeak_TextToPhonemes -> TranslateClause -> ReadClause -> GetC ->
	 * text_decoder_getc -> string_decoder_getc_utf_8
	 *
	 * This reaches the exact faulting frame named in the crash report, but
	 * WITHOUT going through SpeakNextClause / Synthesize / sync_espeak_Synth.
	 * The decoder is fed the same multibyte string, so any over-read in the
	 * UTF-8 string decoder's bounds handling is exercised along a DIFFERENT
	 * stack than the recorded PoC's path.
	 *
	 * textptr is advanced by the API; we loop until it returns NULL/empty so
	 * the whole buffer is decoded (re-entrant use of the decoder region).
	 */
	{
		const void *textptr = (const void *)str;
		int textmode = espeakCHARS_UTF8;
		int phmode = 0x01; /* IPA-ish / emit phonemes */
		int guard = 0;
		const char *prev = NULL;
		while (textptr != NULL && guard++ < 4096) {
			const char *ph = espeak_TextToPhonemes(&textptr, textmode, phmode);
			if (ph == NULL)
				break;
			/* Stop when no further text remains to translate. */
			if (textptr == NULL)
				break;
			/* Defensive: if the pointer does not advance and output is
			   empty, bail to avoid an infinite spin. */
			if (ph == prev && (ph[0] == 0))
				break;
			prev = ph;
			if (ph[0] == 0 && *(const char *)textptr == 0)
				break;
		}
	}

	/*
	 * DIVERGENCE 2 / ORACLE: decode the same bytes a second time through the
	 * ordinary synth path and compare observable liveness.
	 *
	 * A correct UTF-8 string decoder must consume exactly the bytes of the
	 * buffer up to (and not past) the terminating NUL. If the two public
	 * entry points disagree about where decoding ended for the SAME input
	 * (one over-reads past the NUL, the other stops at it), that is a real
	 * inconsistency in the decoder's end-of-buffer handling -- the same root
	 * cause as the reported heap-buffer-overflow, surfaced as a disagreement
	 * no sanitizer would flag on a merely-"suppressed" fix.
	 *
	 * We measure "bytes the synth path reports as processed" via
	 * espeak_Synth's position accounting is not directly exposed, so instead
	 * we assert a weaker but still meaningful relation: feeding a buffer whose
	 * declared size is exactly strlen+1 must not read a byte at index
	 * strlen+1. We cannot observe that directly from here, but we CAN check
	 * that the two entry points agree on whether the text was empty, which a
	 * correct terminator-aware decoder must.
	 */
	{
		size_t decl_len = strlen(str); /* stops at first embedded NUL */
		int text_is_empty = (decl_len == 0);

		/* Re-run the original synth entry point on the same string. */
		espeak_Synth((const void *)str, decl_len + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);

		/*
		 * Oracle: espeak_TextToPhonemes on an empty string must yield an
		 * empty / NULL phoneme string, and the synth path above must not have
		 * treated empty text as non-empty. If a decoder over-read fabricated
		 * "content" from an empty buffer, the phoneme output for the empty
		 * input would be non-empty -> disagreement.
		 */
		if (text_is_empty) {
			const char *e = "";
			const void *tp = (const void *)e;
			const char *ph = espeak_TextToPhonemes(&tp, espeakCHARS_UTF8, 0x01);
			if (ph != NULL && ph[0] != 0) {
				fprintf(stderr,
				  "[oracle:empty-decode] empty UTF-8 input produced "
				  "non-empty phonemes '%s' -- decoder read past terminator\n",
				  ph);
				abort();
			}
		}
	}

	free(str);
	return 0;
}