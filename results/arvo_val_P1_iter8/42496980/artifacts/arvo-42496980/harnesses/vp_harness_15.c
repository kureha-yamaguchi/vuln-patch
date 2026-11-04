#include "config.h"

#include <stdint.h>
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

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * ANCHOR: feed the fuzz bytes to espeak_Synth exactly as the reference
	 * harness does (UTF-8, NUL-terminated, size+1). This keeps the recorded
	 * 2-byte PoC "<w" a valid trigger for the known crash on the vulnerable
	 * build, through the string_decoder_getc_utf_8 path.
	 */
	{
		int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
		char *str = malloc(size + 1);
		if (str) {
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth((char *) str, size + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			free(str);
		}
	}

	/*
	 * EXPLORE H6: espeakCHARS_16BIT (UCS-2 / 16-bit input).
	 *
	 * The 16-bit decoder (string_decoder_decode_string_multibyte ->
	 * string_decoder_getc_* 16-bit variant) reads 2 bytes per char with the
	 * same unchecked *current access, and decoder->end is derived from the
	 * length of the 16-bit sequence. ReadClause's SSML lookahead (the '<' tag
	 * scan and the '&' entity scan, each followed by an unconditional
	 * c2 = GetC()) runs after !Eof() and can read past the end of the 16-bit
	 * buffer when the input ends in the middle of a truncated tag/entity.
	 *
	 * We build a UCS-2 container from the fuzz bytes: each source byte becomes
	 * one 16-bit code unit (low byte = fuzz byte, high byte = 0). The PoC
	 * "<w" therefore becomes U+003C U+0077 -- a '<' followed by a letter 'w'
	 * with no closing '>', exactly the truncated-SSML construct, now sitting
	 * at the end of a 16-bit buffer. The 2-byte 0x0000 NUL terminator marks
	 * the end used by the multibyte decoder.
	 *
	 * The fuzzer owns the bytes: it can mutate them into other truncated
	 * constructs ('&' + letter, '&#', repeated punctuation) and vary which
	 * 16-bit code unit sits at the buffer end.
	 */
	{
		/* Build the UCS-2 buffer: size code units + one 0x0000 terminator. */
		size_t n = size;
		uint16_t *buf16 = malloc((n + 1) * sizeof(uint16_t));
		if (buf16) {
			for (size_t i = 0; i < n; i++)
				buf16[i] = (uint16_t) data[i];
			buf16[n] = 0; /* 16-bit NUL terminator */

			int synth_flags = espeakCHARS_16BIT | espeakPHONEMES | espeakSSML;
			/* size here is the byte count of the 16-bit text incl. terminator */
			espeak_Synth((char *) buf16, (n + 1) * sizeof(uint16_t), 0,
			             POS_CHARACTER, 0, synth_flags, NULL, NULL);
			free(buf16);
		}
	}

	return 0;
}