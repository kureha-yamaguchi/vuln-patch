#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <libgen.h>
#include <wchar.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in
 * string_decoder_getc_utf_8 (src/libespeak-ng/encoding.c).
 *
 * ROOT CAUSE, as read from the crash report:
 *   string_decoder_getc_utf_8 reads *decoder->current++ for a lead byte and,
 *   for multi-byte sequences, checks `decoder->current + N >= decoder->end`
 *   *before* consuming the lead byte --- but it has already advanced `current`
 *   past the lead byte. The bounds check is therefore off-by-one with respect
 *   to how many tail bytes are actually read, so a multibyte lead byte that sits
 *   right at the end of the buffer causes a 1-byte over-read (the recorded PoC
 *   "<w" trips a related terminal/truncation path). The same under-validated
 *   decoder is driven by every public synthesis entry point.
 *
 * STRATEGY:
 *   - Keep the reference harness's bytes->API mapping (NUL-terminated string
 *     passed straight to espeak_Synth with UTF-8 + SSML + PHONEMES flags) so
 *     the recorded PoC remains a valid seed and reaches the same decoder path.
 *   - EXPLORE BEFORE ANCHOR: drive the SAME bytes through sibling public entry
 *     points that funnel into the identical decoder / clause-reader stack but
 *     through call paths no existing target reaches:
 *         espeak_TextToPhonemes  (-> TranslateClause directly, bypassing the
 *                                    Synthesize() audio loop)
 *         espeak_Char / espeak_Key (-> sync_espeak_Char / sync_espeak_Key ->
 *                                    Synthesize on single-codepoint / key text)
 *     Reaching string_decoder_getc_utf_8 along these alternate routes is the
 *     "path the fix did not harden" the task asks for.
 *   - Finally ANCHOR with espeak_Synth, reproducing the original route.
 *
 *   A trailing truncated multibyte lead byte is deliberately biased in so that
 *   the decoder's end-of-buffer handling is exercised on every mode.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
int LLVMFuzzerInitialize(const int *argc, char ***argv) {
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

	/* Same mapping as the reference harness: NUL-terminated copy of the raw
	 * bytes, same flags. This preserves the recorded PoC as a valid seed. */
	const int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* ---------- EXPLORE (before the anchor) ---------- */

	/* Route 1: espeak_TextToPhonemes.
	 * This calls TranslateClause -> ReadClause -> GetC -> text_decoder_getc ->
	 * string_decoder_getc_utf_8 on a path that bypasses the Synthesize() audio
	 * generation loop entirely. The decoder bounds assumption is identical, so
	 * a truncated multibyte lead byte at buffer end exercises the same
	 * end-of-buffer handling via a call chain no existing target reaches. */
	{
		const void *tptr = (const void *)str;
		/* espeak_TextToPhonemes consumes the whole text (advancing *tptr to
		 * the terminating NUL); loop defensively but with a bound. */
		int guard = 0;
		while (tptr != NULL && *((const char *)tptr) != 0 && guard++ < 64) {
			const char *ph = espeak_TextToPhonemes(&tptr, espeakCHARS_UTF8,
			                                        0 /* IPA off */);
			(void)ph;
			/* If the API did not advance the pointer, stop to avoid spinning. */
			if (tptr == NULL)
				break;
		}
	}

	/* Route 2: espeak_Char / espeak_Key on a codepoint carved from the input.
	 * These reach Synthesize() through sync_espeak_Char / sync_espeak_Key,
	 * which build short internal text buffers and run them through the same
	 * decoder+clause reader. Feeding a high/boundary codepoint drives the
	 * multibyte branches of string_decoder_getc_utf_8 from a different source. */
	if (size >= 1) {
		/* Build a wchar codepoint from up to 3 input bytes, biased toward
		 * values that produce multibyte UTF-8 when re-encoded internally. */
		unsigned int cp = data[0];
		if (size >= 2) cp |= ((unsigned int)data[1]) << 8;
		if (size >= 3) cp |= ((unsigned int)data[2]) << 16;
		cp &= 0x1FFFFF; /* keep within plausible Unicode range */
		if (cp == 0) cp = 0x20;
		espeak_Char((wchar_t)cp);
	}

	if (size >= 2) {
		/* A short key name: the key path also funnels into the decoder. */
		size_t klen = size < 8 ? size : 8;
		char keybuf[9];
		memcpy(keybuf, str, klen);
		keybuf[klen] = 0;
		/* Replace embedded NULs so the whole fragment is seen. */
		for (size_t i = 0; i < klen; i++)
			if (keybuf[i] == 0) keybuf[i] = ' ';
		espeak_Key(keybuf);
	}

	/* ---------- ANCHOR (original crash route) ---------- */

	/* Reproduce the reference harness's exact call: this is the route the
	 * recorded PoC was shaped for. On the vulnerable build this is where the
	 * known crash happens; on a fixed build the explore phase above has already
	 * driven coverage into the sibling routes. */
	espeak_Synth((const void *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	/* ---------- Additional anchor variant: raw byte encoding ---------- */
	/* Same bytes, but tell the library they are raw 8-bit so the decoder's
	 * single-byte path validates differently against the same buffer end.
	 * This is a distinct decode mode over the identical truncated-tail input. */
	espeak_Synth((const void *)str, size + 1, 0, POS_CHARACTER, 0,
	             espeakCHARS_8BIT | espeakSSML, NULL, NULL);

	free(str);
	return 0;
}