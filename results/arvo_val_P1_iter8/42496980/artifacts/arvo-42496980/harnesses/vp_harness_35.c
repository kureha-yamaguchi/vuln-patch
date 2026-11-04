#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		espeak_ng_InitializePath(NULL);
		espeak_ng_ERROR_CONTEXT ctx = NULL;
		if (espeak_ng_Initialize(&ctx) != ENS_OK)
			return 0;
		if (espeak_ng_InitializeOutput(ENOUTPUT_MODE_SYNCHRONOUS, 0, NULL) != ENS_OK)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Lock a voice/translator so the encoding field is valid. */
		if (espeak_ng_SetVoiceByName("en") != ENS_OK)
			return 0;
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/*
	 * ROUTE: espeak_ng_Synthesize with espeakCHARS_16BIT (UCS-2 / 16-bit).
	 * This selects the multibyte/16-bit decoder getc in
	 * text_decoder_decode_string_multibyte -> string_decoder_getc_*,
	 * a DIFFERENT decoder path than the UTF-8 getc the recorded PoC walks.
	 *
	 * We build a 16-bit container IN THE HARNESS: each source byte becomes one
	 * 16-bit code unit, and we place the 0x0000 terminator exactly at the end,
	 * so the decoder 'end' lands right where ReadClause's SSML tag/entity
	 * lookahead does its unconditional post-EOF GetC() — the H6 over-read site.
	 *
	 * The fuzzer OWNS the bytes: whatever bytes it supplies become the 16-bit
	 * units, so '<' 'w' style truncated tags map straight through and the
	 * recorded 2-byte PoC still drives a truncated-tag lookahead.
	 */

	/* Cap work so throughput stays high and we don't wander into heavy
	   dictionary/word-translation stages on large inputs. */
	size_t n = size;
	if (n > 64)
		n = 64;

	/* One 16-bit unit per input byte + one terminator unit. */
	uint16_t *buf16 = (uint16_t *)malloc((n + 1) * sizeof(uint16_t));
	if (!buf16)
		return 0;

	for (size_t i = 0; i < n; i++)
		buf16[i] = (uint16_t)data[i];   /* fuzzer controls each 16-bit code unit */
	buf16[n] = 0x0000;                  /* NUL terminator at exact buffer end */

	/* Drive the real public API into the 16-bit decoder path.
	 * espeakSSML enables the '<' tag and '&' entity lookahead branches whose
	 * unconditional c2 = GetC() reads one unit past end on a truncated tag.
	 * We deliberately give the fuzzer the whole flag-relevant input (the units)
	 * and do NOT clamp the content to "safe" values. */
	int flags = espeakCHARS_16BIT | espeakSSML | espeakENDPAUSE;

	/* size passed in 16-bit units+terminator, matching the buffer we built;
	 * position_type POS_CHARACTER with 0 position/end_position keeps the
	 * skip/end lookahead inert so we test the plain tag-scan over-read. */
	espeak_ng_Synthesize((const void *)buf16,
	                     (n + 1) * sizeof(uint16_t),
	                     0, POS_CHARACTER, 0,
	                     flags, NULL, NULL);

	free(buf16);
	return 0;
}