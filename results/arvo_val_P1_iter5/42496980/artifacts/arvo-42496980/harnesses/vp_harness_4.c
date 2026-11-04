#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

/* Build a UTF-8 text buffer whose trailing bytes land on a 4-byte lead byte
 * (0xF0-class) near the end of the allocation, so string_decoder_getc_utf_8's
 * `decoder->current + 3 >= decoder->end` off-by-one is reached.  The caller
 * carves the controlling trailing-lead-byte value from the fuzz bytes; the
 * fuzzer owns the rest of the payload. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		/* ESPEAK_DATA_PATH is expected to already be set by the OSS-Fuzz
		 * runner's environment / build layout; initialise once. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve a mode byte that selects which 4-byte-class trailing lead byte we
	 * splice, and how many tail bytes follow it (0..2 -> short sequence, which
	 * is what reaches the unhardened past-end read). Give the fuzzer the full
	 * range of the controlling value; do NOT clamp to a "safe" encoding. */
	uint8_t ctrl = data[0];

	/* Trailing lead byte: force the 0xF0-class (4-byte sequence) branch.
	 * ctrl's low 3 bits select among 0xF0..0xF7 so the fuzzer can also reach
	 * invalid 4-byte leads; the branch dispatch only looks at (c & 0xF0). */
	uint8_t trailing_lead = (uint8_t)(0xF0 | (ctrl & 0x07));

	/* Number of tail bytes to append after the trailing lead (0, 1 or 2):
	 * fewer than 3 is precisely the short-buffer condition that makes
	 * `current + 3 >= end` fail to protect the subsequent reads. */
	size_t n_tail = (size_t)((ctrl >> 3) & 0x03); /* 0..3 */
	if (n_tail > 2) n_tail = 2;

	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	/* Construct the text: fuzz payload, then the trailing 4-byte lead, then
	 * fewer-than-needed continuation bytes, then NUL terminator.  The decoder's
	 * `end` is set from this buffer's decoded length. */
	size_t total = payload_len + 1 /*lead*/ + n_tail;
	char *str = (char *)malloc(total + 1);
	if (!str)
		return 0;

	size_t pos = 0;
	if (payload_len) {
		memcpy(str + pos, payload, payload_len);
		pos += payload_len;
	}
	str[pos++] = (char)trailing_lead;
	for (size_t i = 0; i < n_tail; i++) {
		/* continuation bytes drawn from the payload tail so the fuzzer can
		 * steer them (valid 0x80-class vs. not, changing the branch exit). */
		uint8_t cb = payload_len ? (uint8_t)(0x80 | (payload[(i) % payload_len] & 0x3F))
		                         : 0x80;
		str[pos++] = (char)cb;
	}
	str[pos] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* NEW ROUTE: espeak_Key -> sync_espeak_Key -> Synthesize -> SpeakNextClause
	 * -> TranslateClause -> ReadClause -> GetC -> text_decoder_getc
	 * -> string_decoder_getc_utf_8.  This public entry point is not used by any
	 * accepted harness, and reaches the decoder via a different caller of
	 * Synthesize than espeak_Synth does.  espeak_Key takes a NUL-terminated
	 * key-name string, which is fed through the same multibyte decoder. */
	espeak_Key((const char *)str);

	/* Also drive the same bytes as a character-name key via espeak_Char for an
	 * additional sibling caller of Synthesize (sync_espeak_Char).  Use the
	 * first decoded codepoint-ish value from the payload so it is fuzzer-steered
	 * but still exercises the Char entry's own text construction. */
	if (payload_len >= 1) {
		wchar_t ch = (wchar_t)(payload[0] | ((wchar_t)trailing_lead << 8));
		espeak_Char(ch);
	}

	/* Finally, reproduce the anchored route through the reference mapping so the
	 * recorded PoC remains a valid seed: feed the SAME constructed buffer to
	 * espeak_Synth exactly as the reference harness does (NUL-terminated,
	 * size+1).  On the fixed build this runs after the new routes above. */
	espeak_Synth((const char *)str, total + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}