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
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		/* fix the voice once so no mid-run SetTranslator2/DeleteTranslator
		 * is triggered by our input, steering away from the
		 * TranslateRules / SetWordStress use-after-free paths. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* H6: UCS-2 / 16-bit input decoder (text_decoder_decode_string_multibyte
	 * with espeakCHARS_16BIT selects string_decoder_getc_wchar-style
	 * multibyte getc). The SSML tag/entity lookahead in ReadClause calls
	 * GetC() unconditionally after EOF, over-reading the 16-bit buffer.
	 *
	 * Build the UCS-2 container in the harness: each fuzz byte becomes one
	 * little-endian 16-bit code unit, then a 0x0000 terminator. The PoC
	 * "<w" thus becomes the 16-bit sequence U+003C U+0077, which still
	 * drives the '<' tag-scan lookahead that over-reads at end-of-buffer,
	 * but now through the 16-bit decoder getc rather than the UTF-8 one. */

	/* keep it small and fast; cap payload length */
	size_t n = size;
	if (n > 4096)
		n = 4096;

	/* (n + 1) code units: payload + terminator; 2 bytes each */
	size_t ncells = n + 1;
	uint16_t *buf16 = (uint16_t *) malloc(ncells * sizeof(uint16_t));
	if (!buf16)
		return 0;

	for (size_t i = 0; i < n; i++)
		buf16[i] = (uint16_t) data[i];      /* widen each byte to a UCS-2 unit */
	buf16[n] = 0;                           /* 0x0000 terminator */

	/* flags: espeakSSML enables the '<' tag and '&' entity lookahead
	 * paths that violate the decoder's EOF contract;
	 * espeakCHARS_16BIT selects the 16-bit (UCS-2) decoder — the H6 getc. */
	unsigned int flags = espeakSSML | espeakCHARS_16BIT;

	/* byte size argument: total bytes of the 16-bit buffer including
	 * terminator, matching how espeak_ng_Synthesize's size param is used. */
	size_t byte_size = ncells * sizeof(uint16_t);

	espeak_ng_Synthesize(buf16, byte_size, 0, POS_CHARACTER, 0,
	                     flags, NULL, NULL);

	free(buf16);

	return 0;
}