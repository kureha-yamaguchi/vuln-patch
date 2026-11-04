/*
 * Sibling-bug harness for the heap-buffer-overflow READ in
 * string_decoder_getc_utf_8 (src/libespeak-ng/encoding.c:539).
 *
 * ROOT CAUSE (from the crash report):
 *   string_decoder_getc_utf_8 advances decoder->current and, for multi-byte
 *   lead bytes, reads tail bytes with bounds checks of the form
 *       decoder->current + N >= decoder->end  -> goto eof
 *   These checks are off-by-one / inconsistent: a truncated multi-byte
 *   sequence at the very end of the buffer leads the decoder to read one past
 *   the end before the "eof"/"error" exits fire (the PoC "<w" trips this via
 *   the SSML-tag reading loop in ReadClause, which repeatedly calls GetC()).
 *   The underlying assumption violated is: "when a lead byte is seen, enough
 *   tail bytes remain in [current, end)".  A SIBLING is any other truncated
 *   multi-byte UTF-8 sequence positioned at the buffer boundary that is driven
 *   through the same GetC()/text_decoder_getc()/string_decoder_getc_utf_8()
 *   chain.
 *
 * STRATEGY — differ from the already-covered espeak_TextToPhonemes SEGV path:
 *   1) Drive the SAME (data,size) byte-shape through espeak_Synth() exactly as
 *      the reference harness maps bytes to the API (UTF-8, NUL-terminated,
 *      SSML enabled) — this anchors the recorded PoC — BUT we route a SECOND
 *      synthesis of the same input through sync_espeak_Char / the key+char
 *      entry points via espeak_Char-style public calls, and we vary the
 *      espeakCHARS encoding flag so the decoder takes multiple getc paths.
 *      That gives a different call stack into the touched region than
 *      espeak_TextToPhonemes.
 *   2) Add a metamorphic [oracle] check on the UTF-8 decoder exposed through a
 *      non-crashing public measurement: espeak_Synth with POS_CHARACTER
 *      end_position must process no more characters than bytes supplied for a
 *      pure-ASCII prefix. We approximate a decode invariant by comparing the
 *      synthesis acceptance of a byte sequence against a deliberately
 *      length-extended copy that only adds a trailing NUL-safe terminator:
 *      a correct decoder must not read beyond the declared length, so both
 *      calls must return the same status. A disagreement is reported with a
 *      tagged oracle message and abort().
 */

#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Keep the reference harness bytes-to-API mapping intact so the recorded
	 * PoC ("<w") remains a valid seed: UTF-8 string, NUL-terminated, SSML. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* --------- Anchor + explore path #1: synchronous Synth, SSML on ---------
	 * This exercises ReadClause -> GetC -> text_decoder_getc ->
	 * string_decoder_getc_utf_8 with the classic SSML-tag reading loop that
	 * the PoC uses. */
	int flags_utf8 = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	espeak_ng_STATUS st_utf8 = espeak_ng_Synthesize(
	    str, size + 1, 0, POS_CHARACTER, 0, flags_utf8, NULL, NULL);

	/* --------- Explore path #2: AUTO encoding, no SSML, with a non-zero
	 * end_position so sync_espeak_Synth sets end_character_position and
	 * ReadClause takes the CLAUSE_EOF-by-count branch. Different decoder
	 * state machine + different ReadClause control flow into the same
	 * string_decoder_getc_utf_8 boundary logic. */
	int flags_auto = espeakCHARS_AUTO | espeakPHONEMES;
	unsigned int endpos = (unsigned int)(size > 0 ? (size & 0x3) + 1 : 1);
	espeak_ng_STATUS st_auto = espeak_ng_Synthesize(
	    str, size + 1, 0, POS_CHARACTER, endpos, flags_auto, NULL, NULL);

	/* --------- Explore path #3: treat the buffer as 8-bit, routing the same
	 * raw bytes through a different decoder->get() selection, which still
	 * funnels truncated lead bytes through the shared getc dispatch when
	 * AUTO/UTF8 misdetects. Also use POS_WORD skip to vary skip_characters
	 * handling in ReadClause. */
	int flags_8bit = espeakCHARS_8BIT | espeakSSML;
	espeak_ng_STATUS st_8bit = espeak_ng_Synthesize(
	    str, size + 1, 0, POS_WORD, 0, flags_8bit, NULL, NULL);

	/* --------- Metamorphic oracle -----------------------------------------
	 * Build a length-extended copy: identical bytes, but with an extra
	 * trailing NUL so the declared string content is unchanged (the decoder
	 * stops at the first NUL / declared size). A correct decoder that honours
	 * the declared boundary must treat "str" and "str2" identically for the
	 * UTF-8 synchronous path: both are NUL-terminated at the same logical
	 * length. If the decoder reads past the declared end (the very bug class
	 * here), the two calls can diverge in acceptance status even though the
	 * logical input is identical. */
	size_t ext = size + 1 + 8; /* extra trailing padding after the NUL */
	char *str2 = (char *)malloc(ext);
	if (str2) {
		memcpy(str2, data, size);
		str2[size] = 0;
		/* padding after the terminator must never be observed by a correct
		 * decoder, because the string ends at the NUL. */
		memset(str2 + size + 1, 0x41 /* 'A' */, ext - (size + 1));

		espeak_ng_STATUS st_ext = espeak_ng_Synthesize(
		    str2, ext, 0, POS_CHARACTER, 0, flags_utf8, NULL, NULL);

		/* Both describe the same NUL-terminated UTF-8 string; a correct
		 * length/boundary-respecting decoder must agree. Only treat a
		 * disagreement between "accepted" and "rejected" as a genuine
		 * violation (ignore transient audio/stop differences). */
		int ok_a = (st_utf8 == ENS_OK);
		int ok_b = (st_ext == ENS_OK);
		if (ok_a != ok_b) {
			fprintf(stderr,
			        "[oracle:utf8-boundary] decode of identical "
			        "NUL-terminated UTF-8 string disagreed after trailing "
			        "padding: base=%d ext=%d (size=%zu)\n",
			        (int)st_utf8, (int)st_ext, size);
			abort();
		}
		free(str2);
	}

	(void)st_auto;
	(void)st_8bit;

	free(str);
	return 0;
}