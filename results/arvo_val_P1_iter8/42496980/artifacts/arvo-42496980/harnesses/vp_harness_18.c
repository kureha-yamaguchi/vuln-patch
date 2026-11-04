#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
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

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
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

	/* ----------------------------------------------------------------
	 * NEW ROUTE (H6): drive the UCS-2 / 16-bit decoder path.
	 *
	 * Synthesize() calls text_decoder_decode_string_multibyte() with the
	 * translator->encoding selected by flags; espeakCHARS_16BIT selects
	 * string_decoder_getc for 16-bit units, whose *current read is
	 * unchecked in exactly the same way as the UTF-8 getc. A truncated
	 * SSML tag ("<w" style) at the buffer end makes ReadClause's post-EOF
	 * GetC over-read 2 bytes past the UCS-2 buffer.
	 *
	 * We build the 16-bit container ourselves: copy the fuzz bytes into a
	 * uint16-aligned buffer and append a 0x0000 terminator. We drive this
	 * FIRST, before the anchored UTF-8 call, so on the fixed build the
	 * fuzzer explores this route, and we go through espeak_ng_Synthesize
	 * (a public entry point no accepted harness uses for this path).
	 * ---------------------------------------------------------------- */
	{
		/* round the payload up to a whole number of 16-bit units, then
		 * add a 0x0000 terminator unit. The decoder's end is derived
		 * from the terminator, so splicing a truncated tag exactly at
		 * the end exercises the unchecked read. */
		size_t units = size / 2;            /* whole 16-bit code units from fuzz data */
		size_t total_units = units + 1;     /* + NUL terminator unit */
		uint16_t *buf16 = (uint16_t *)malloc(total_units * sizeof(uint16_t));
		if (buf16) {
			if (units > 0)
				memcpy(buf16, data, units * 2);
			buf16[units] = 0x0000;          /* UCS-2 NUL terminator */

			/* flags: 16-bit chars + SSML enables the '<' tag / '&' entity
			 * lookahead paths in ReadClause that call GetC past EOF. */
			unsigned int flags16 =
				espeakCHARS_16BIT | espeakSSML | espeakENDPAUSE;

			espeak_ng_Synthesize((const void *)buf16,
			                     total_units * sizeof(uint16_t),
			                     0, POS_CHARACTER, 0,
			                     flags16, NULL, NULL);

			free(buf16);
		}
	}

	/* ----------------------------------------------------------------
	 * ANCHOR: feed the PoC bytes to the API exactly as the reference
	 * harness does (raw bytes, NUL-terminated, UTF-8 + SSML + PHONEMES).
	 * This keeps the recorded 2-byte "<w" PoC a valid seed that trips the
	 * known UTF-8 getc over-read on the vulnerable build.
	 * ---------------------------------------------------------------- */
	{
		char *str = (char *)malloc(size + 1);
		if (str) {
			if (size > 0)
				memcpy(str, data, size);
			str[size] = 0;

			int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
			espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			free(str);
		}
	}

	return 0;
}