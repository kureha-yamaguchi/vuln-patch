#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * ANCHOR: feed the PoC bytes to espeak_Synth exactly as the reference
	 * harness does (same byte-to-API mapping), so the recorded 2-byte PoC
	 * "<w" still drives GetC() past the end of the heap text buffer through
	 * the SSML '<' tag lookahead. espeakSSML enables the tag path; the UTF-8
	 * decoder's unchecked *current read is the root cause.
	 *
	 * EXPLORE (H6): before the anchoring UTF-8 call, drive the SAME bytes
	 * through the UCS-2 / 16-bit decoder path. We build the 16BIT container
	 * in the harness: copy the fuzz bytes into a uint16-aligned buffer and
	 * append a 0x0000 terminator, then call espeak_Synth with
	 * espeakCHARS_16BIT|espeakSSML. This exercises
	 * text_decoder_decode_string_multibyte -> string_decoder_getc (16-bit
	 * variant) under the same no-bounds-check contract that ReadClause's
	 * post-EOF GetC violates. The fuzzer owns the bytes; we don't clamp them.
	 *
	 * We keep per-input work bounded and avoid steering into the translator
	 * teardown / dictionary path that produces the unrelated TranslateRules
	 * use-after-free: we do not switch voices or change translators here.
	 */

	/* ---- H6 route: UCS-2 / 16-bit input ---- */
	{
		/* Copy fuzz bytes into a 16-bit-aligned buffer with a 0x0000
		 * terminator. Interpret the raw bytes as little-endian 16-bit
		 * code units (the decoder reads 2 bytes per char). A truncated
		 * SSML tag whose last 16-bit unit is '<' plus a letter lets the
		 * post-EOF GetC over-read the 16-bit buffer. */
		size_t n16 = size / 2;            /* whole 16-bit units from input */
		uint16_t *buf16 = (uint16_t *)malloc((n16 + 1) * sizeof(uint16_t));
		if (buf16) {
			if (n16)
				memcpy(buf16, data, n16 * 2);
			buf16[n16] = 0x0000;          /* 2-byte NUL terminator */

			int flags16 = espeakCHARS_16BIT | espeakSSML | espeakPHONEMES;
			espeak_Synth((const char *)buf16, (n16 + 1) * 2,
			             0, POS_CHARACTER, 0, flags16, NULL, NULL);
			free(buf16);
		}
	}

	/* ---- Anchor route: UTF-8 input, exactly as reference harness ---- */
	{
		int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
		char *str = malloc(size + 1);
		if (str) {
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			free(str);
		}
	}

	return 0;
}