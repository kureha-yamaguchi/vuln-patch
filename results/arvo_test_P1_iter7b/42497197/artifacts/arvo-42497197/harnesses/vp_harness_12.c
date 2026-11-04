#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

/* Build a UTF-8-clean payload from the fuzz bytes so the input decoder
 * (string_decoder_getc_utf_8 via ReadClause) never over-reads past the end.
 * We validate every multibyte sequence; any malformed / truncated sequence
 * is dropped, guaranteeing the decoder stops cleanly at the NUL terminator.
 * The output drives the H3 route: individual-letter spelling through
 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter, where the
 * fixed-size single_letter[10] buffer and the unbounded letter-group reads
 * are exercised with multibyte letters carved from the fuzz bytes. */
static size_t sanitize_utf8(const uint8_t *in, size_t n, char *out) {
	size_t i = 0, o = 0;
	while (i < n) {
		uint8_t c = in[i];
		if (c == 0) { i++; continue; }           /* drop embedded NULs */
		if (c < 0x80) {                           /* ASCII */
			out[o++] = (char)c;
			i++;
			continue;
		}
		int extra;
		if ((c & 0xE0) == 0xC0) extra = 1;
		else if ((c & 0xF0) == 0xE0) extra = 2;
		else if ((c & 0xF8) == 0xF0) extra = 3;
		else { i++; continue; }                   /* invalid lead byte: drop */

		/* need all continuation bytes present in-buffer */
		if (i + (size_t)extra >= n) break;        /* truncated tail: stop */
		int ok = 1;
		for (int k = 1; k <= extra; k++) {
			if ((in[i + k] & 0xC0) != 0x80) { ok = 0; break; }
		}
		if (!ok) { i++; continue; }
		/* copy the complete, valid multibyte char */
		for (int k = 0; k <= extra; k++)
			out[o++] = (char)in[i + k];
		i += (size_t)(extra + 1);
	}
	out[o] = 0;
	return o;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* ESPEAK_DATA_PATH must point at the installed espeak-ng-data.
		 * The reference harness derives it from argv[0]; OSS-Fuzz sets it
		 * in the environment of this target's run dir. Initialize sync. */
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* NEW ROUTE: select a voice via espeak_ng_SetVoiceByName (not used by
		 * accepted harnesses). This also ensures the global translator is
		 * non-NULL before any synthesis, avoiding API-ordering crashes. */
		if (espeak_ng_SetVoiceByName("en") != ENS_OK)
			return 0;
		initialized = 1;
	}

	if (size == 0 || size > (1u << 16))
		return 0;

	/* Carve a control byte that selects how aggressively we spell letters,
	 * then treat the remainder as the letter payload. Give the fuzzer the
	 * whole range of letter bytes (no clamping of the characters). */
	uint8_t ctrl = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Clean, bounded UTF-8 body so the decoder never reads past the NUL. */
	char *body = malloc(plen * 1 + 1);
	if (!body) return 0;
	size_t blen = sanitize_utf8(payload, plen, body);
	if (blen == 0) { free(body); return 0; }

	/* Wrap the body in an SSML <say-as interpret-as="characters"> element so
	 * TranslateClause routes the word through SpeakIndividualLetters ->
	 * TranslateLetter -> LookupLetter (the assigned H3 site), spelling each
	 * (possibly multibyte) letter individually. The control byte toggles
	 * the say-as detail level to reach the capital/char-code branches too. */
	const char *mode;
	switch (ctrl & 3) {
		case 0:  mode = "characters"; break;
		case 1:  mode = "glyphs";     break;
		case 2:  mode = "characters"; break;
		default: mode = "glyphs";     break;
	}

	const char *pre  = "<say-as interpret-as=\"";
	const char *mid  = "\">";
	const char *post = "</say-as>";

	size_t total = strlen(pre) + strlen(mode) + strlen(mid) + blen + strlen(post);
	char *str = malloc(total + 1);
	if (!str) { free(body); return 0; }

	char *w = str;
	memcpy(w, pre, strlen(pre));   w += strlen(pre);
	memcpy(w, mode, strlen(mode)); w += strlen(mode);
	memcpy(w, mid, strlen(mid));   w += strlen(mid);
	memcpy(w, body, blen);         w += blen;
	memcpy(w, post, strlen(post)); w += strlen(post);
	*w = 0;
	size_t slen = (size_t)(w - str);

	int synth_flags = espeakCHARS_UTF8 | espeakSSML;

	/* Pass the true allocated length including the NUL, exactly like the
	 * reference harness, so the decoder sees a correctly sized buffer. */
	espeak_Synth(str, slen + 1, 0, POS_CHARACTER, 0, synth_flags, NULL, NULL);

	/* Second route into the same region with a bare, non-SSML word so the
	 * same multibyte letters flow through TranslateWord3 -> (spell path) and
	 * the plain rule-matching letter-group reads, varying the entry path. */
	{
		int plain_flags = espeakCHARS_UTF8;
		espeak_Synth(body, blen + 1, 0, POS_CHARACTER, 0, plain_flags, NULL, NULL);
	}

	free(str);
	free(body);
	return 0;
}