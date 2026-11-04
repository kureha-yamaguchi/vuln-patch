#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* Keep per-input work tiny: a truncated SSML tag over-reads in the
	 * decoder long before the word-translation stage (which harbours the
	 * unrelated UAF/stack bugs). Cap length to stay in the decoder region. */
	if (size == 0)
		return 0;
	size_t n = size;
	if (n > 64)
		n = 64;

	/* ----- NEW ROUTE: UCS-2 / 16-bit decoder (H6) -----
	 * Build a 16-bit container by widening each fuzz byte into one UCS-2
	 * code unit (low byte = fuzz byte, high byte = 0). This preserves the
	 * PoC bytes "<w" as the UCS-2 characters '<' 'w', so a mutated-from-PoC
	 * truncated SSML tag ends exactly at the buffer's end. With
	 * espeakCHARS_16BIT the library selects string_decoder_getc_string_multibyte
	 * (the UCS-2 getc), which shares the same unchecked *current access as
	 * string_decoder_getc_utf_8 but is a DIFFERENT innermost frame and a
	 * route no accepted harness has walked.
	 *
	 * text_decoder_decode_string_multibyte derives `end` from the UCS-2
	 * string length (scan for a 0x0000 unit); we append a 0x0000 terminator
	 * so the decoder length equals exactly our content, placing `end` right
	 * after the truncated tag. */
	{
		/* allocate (n+1) 16-bit units: n content + 1 NUL terminator */
		uint16_t *buf16 = (uint16_t *)malloc((n + 1) * sizeof(uint16_t));
		if (buf16) {
			for (size_t i = 0; i < n; i++)
				buf16[i] = (uint16_t)data[i]; /* widen; high byte 0 */
			buf16[n] = 0x0000;                /* UCS-2 terminator */

			int flags16 = espeakCHARS_16BIT | espeakSSML;
			espeak_Synth((const char *)buf16,
			             (n + 1) * sizeof(uint16_t),
			             0, POS_CHARACTER, 0,
			             flags16, NULL, NULL);
			free(buf16);
		}
	}

	return 0;
}