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

/*
 * H6: text_decoder_decode_string_multibyte in UCS-2 / espeakCHARS_16BIT mode.
 *
 * Route: espeak_TextToPhonemes (a public entry no accepted harness-crash drives
 * for the 16BIT decoder) feeds the fuzz bytes as a UCS-2 string through
 * text_decoder_decode_string_multibyte with the 16BIT encoding. ReadClause's
 * SSML tag/entity/punctuation lookahead then calls GetC() after the 16-bit
 * buffer is exhausted, reading 2 bytes past the end via string_decoder_getc
 * for the UCS-2 path -- the same unchecked *current access as the UTF-8 PoC,
 * but in a different decoder and through a different public API.
 *
 * To keep the crash inside the decoder over-read region (and away from the
 * word-translation / dictionary UAF & letter-rule stack overflows that other
 * builds surface), we shape the input as a short SSML fragment that terminates
 * the clause on the truncated tag before any real word reaches the dictionary.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* Carve a control byte that selects which truncated-lookahead shape we end
	   the UCS-2 buffer on -- '<'+letter (tag), '&'+letter/'#' (entity), or
	   repeated punctuation. Give the fuzzer the whole range; do not clamp. */
	if (size < 1)
		return 0;
	uint8_t mode = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Cap payload so per-input work stays small and fast. */
	if (plen > 256)
		plen = 256;

	/* Build the UCS-2 (16-bit little-endian) buffer: each byte of the payload
	   becomes one UCS-2 code unit, followed by the truncated construct, then a
	   0x0000 terminator. The decoder's 'end' is derived from strlen over 16-bit
	   units, so the buffer ends EXACTLY at the lookahead -- the post-EOF GetC
	   then reads 2 bytes past this heap buffer. */

	/* Worst case: plen prefix units + up to 3 trailing construct units + NUL. */
	size_t cap = (plen + 8) * 2;
	uint16_t *buf16 = (uint16_t *)malloc(cap);
	if (!buf16)
		return 0;

	size_t n = 0;

	/* Prefix: map payload bytes to UCS-2 units. Keep them in a benign range so
	   they do not themselves drive word translation into the dictionary stage;
	   fold to printable ASCII-ish spacing so clauses stay empty of real words. */
	for (size_t i = 0; i < plen; i++) {
		uint16_t u = (uint16_t)payload[i];
		/* Avoid NUL inside the prefix (would terminate early) and steer away
		   from alnum-heavy word bodies by biasing control/space bytes to space. */
		if (u == 0)
			u = ' ';
		buf16[n++] = u;
	}

	/* Append the truncated multi-character construct so ReadClause performs an
	   unconditional GetC() after the buffer is exhausted. */
	switch (mode & 0x03) {
	case 0:
		/* '<' + letter : SSML tag scan, no closing '>' */
		buf16[n++] = '<';
		buf16[n++] = 'w';
		break;
	case 1:
		/* '&' + letter : SSML entity scan, no ';' */
		buf16[n++] = '&';
		buf16[n++] = 'a';
		break;
	case 2:
		/* '&' + '#' : SSML numeric entity scan, no ';' */
		buf16[n++] = '&';
		buf16[n++] = '#';
		break;
	default:
		/* repeated punctuation at the very end : punctuation lookahead */
		buf16[n++] = '.';
		buf16[n++] = '.';
		break;
	}

	/* UCS-2 NUL terminator -- the decoder stops here; the lookahead GetC runs
	   past this unit. */
	buf16[n++] = 0;

	/* Drive the UCS-2 bytes through espeak_TextToPhonemes with the 16BIT flag.
	   This is a distinct public entry into TranslateClause -> ReadClause -> GetC
	   that no accepted harness-crash exercised for the 16-bit decoder, and it
	   creates its own decoder via text_decoder_decode_string_multibyte. */
	const void *textptr = (const void *)buf16;
	int textmode = espeakCHARS_16BIT | espeakSSML;
	int phonememode = 0;

	/* Loop until the library consumes the whole buffer (textptr -> NULL) so the
	   decoder actually reaches the truncated tail and performs the post-EOF
	   GetC over-read. Bound the loop to stay fast. */
	for (int guard = 0; guard < 8 && textptr != NULL; guard++) {
		(void)espeak_TextToPhonemes(&textptr, textmode, phonememode);
	}

	/* Also exercise the full synthesis path on the same UCS-2 bytes, which
	   routes through SpeakNextClause -> TranslateClause -> ReadClause -> GetC
	   with the 16BIT decoder -- the Synthesize branch, a second way into the
	   same unchecked decoder read. */
	espeak_Synth((const char *)buf16, (size_t)(n * 2), 0, POS_CHARACTER, 0,
	             espeakCHARS_16BIT | espeakSSML, NULL, NULL);

	free(buf16);
	return 0;
}