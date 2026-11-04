#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <stdio.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/*
	 * ANCHOR: reproduce the reference harness's exact byte-to-API mapping
	 * so the recorded PoC ("<w") still drives the UTF-8 decoder the same
	 * way on the vulnerable build. The reference copies data into a
	 * malloc(size+1) NUL-terminated buffer and passes (str, size+1) with
	 * UTF-8 | PHONEMES | SSML.
	 *
	 * To avoid wandering into the unrelated translation/dictionary
	 * use-after-free paths (SetWordStress / LookupDict2 / IsLetterGroup),
	 * only drive synthesis for SHORT inputs: the decoder over-read at the
	 * end of the buffer fires on truncated SSML constructs long before any
	 * full word gets to the dictionary stage.
	 */
	if (size == 0 || size > 64)
		return 0;

	int flags_utf8 = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth((char *) str, size + 1, 0, POS_CHARACTER, 0,
	             flags_utf8, NULL, NULL);
	free(str);

	/*
	 * NEW ROUTE (H6): UCS-2 / 16-bit decoder.
	 *
	 * espeak_Synth with espeakCHARS_16BIT routes into
	 * text_decoder_decode_string_multibyte with the 16-bit (UCS-2) decoder
	 * (string_decoder_getc_string_multibyte for 16 bit), which reads 2
	 * bytes per getc under the same "current < end" assumption that the
	 * UTF-8 getc violates. ReadClause's SSML lookahead (the '<' tag scan
	 * and '&' entity scan, each followed by an unconditional GetC after the
	 * input is exhausted) therefore over-reads past the 16-bit buffer.
	 *
	 * Build the UCS-2 container in the harness: each input byte becomes one
	 * uint16 code unit, then append a 0x0000 terminator. The fuzzer owns
	 * the bytes; a truncated SSML tag such as "<w" with no closing '>'
	 * ends exactly at the lookahead and reaches the post-EOF GetC in the
	 * 16-bit decoder.
	 */
	{
		size_t n16 = size;                 /* number of 16-bit code units */
		uint16_t *buf16 = malloc((n16 + 1) * sizeof(uint16_t));
		if (buf16) {
			for (size_t i = 0; i < n16; i++)
				buf16[i] = (uint16_t) data[i];  /* low byte = input byte */
			buf16[n16] = 0;                     /* 0x0000 terminator */

			int flags_16 = espeakCHARS_16BIT | espeakPHONEMES | espeakSSML;

			/* size argument: byte length of the 16-bit buffer incl. NUL */
			espeak_Synth((const char *) buf16,
			             (n16 + 1) * sizeof(uint16_t),
			             0, POS_CHARACTER, 0,
			             flags_16, NULL, NULL);
			free(buf16);
		}
	}

	return 0;
}