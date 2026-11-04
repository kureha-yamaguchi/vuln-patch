#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

#include <stddef.h>
#include <stdio.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

/* LibFuzzer entry points */
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv);

static char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/*
 * H1: string_decoder_getc_utf_8 via the espeak_Synth_Mark public entry point
 * (sync_espeak_Synth_Mark -> Synthesize -> text_decoder_decode_string_multibyte
 *  -> SpeakNextClause -> TranslateClause -> ReadClause -> GetC
 *  -> text_decoder_getc -> string_decoder_getc_utf_8).
 *
 * espeak_Synth_Mark is a distinct public API not exercised by any accepted
 * harness: it reaches the same decoder getc path but through
 * sync_espeak_Synth_Mark, which the accepted set does not call.
 *
 * To hit the still-off-by-one 2/3/4-byte branches we force the fuzz buffer to
 * END on a UTF-8 lead byte with insufficient tail bytes, carving the lead-byte
 * class from a control byte so libFuzzer can walk through the 0xC0/0xE0/0xF0
 * dispatch arms whose `current + N >= end` checks are off-by-one.
 */

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/*
	 * Carve a control byte that (a) selects which multibyte lead-byte class
	 * we splice onto the tail, and (b) chooses the position/flag details.
	 * The remaining bytes are the text payload, passed through unchanged so
	 * that the recorded 2-byte PoC ("<w") still flows straight into the
	 * decoder as a valid UTF-8 seed.
	 */
	uint8_t ctrl = data[0];
	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	/*
	 * Build the text buffer. We copy the payload, then OPTIONALLY force the
	 * final byte to a UTF-8 lead byte with missing tails so the off-by-one
	 * branches in string_decoder_getc_utf_8 are driven past end.
	 * The lead-byte class is taken from the control byte so the fuzzer can
	 * reach each of the 2/3/4-byte arms.
	 */
	size_t buf_len = payload_len;
	char *str = (char *)malloc(buf_len + 2);
	if (!str)
		return 0;

	if (payload_len)
		memcpy(str, payload, payload_len);

	/*
	 * Splice a trailing lead byte (truncated multibyte sequence) based on
	 * the low bits of the control byte. Values chosen to hit distinct arms:
	 *   0 : leave payload as-is (lets the raw PoC through)
	 *   1 : 2-byte lead 0xC2
	 *   2 : 2-byte lead 0xDF
	 *   3 : 3-byte lead 0xE0
	 *   4 : 3-byte lead 0xEF
	 *   5 : 4-byte lead 0xF0
	 *   6 : 4-byte lead 0xF4
	 *   7 : 4-byte lead 0xF7
	 */
	switch (ctrl & 0x07) {
	case 1: str[buf_len++] = (char)0xC2; break;
	case 2: str[buf_len++] = (char)0xDF; break;
	case 3: str[buf_len++] = (char)0xE0; break;
	case 4: str[buf_len++] = (char)0xEF; break;
	case 5: str[buf_len++] = (char)0xF0; break;
	case 6: str[buf_len++] = (char)0xF4; break;
	case 7: str[buf_len++] = (char)0xF7; break;
	default: break; /* raw payload only */
	}

	str[buf_len] = 0;

	/*
	 * Select flags: always request UTF-8 chars so the utf-8 get() callback
	 * is bound, and vary SSML/PHONEMES bits from the control byte so clause
	 * parsing takes different paths while still reaching GetC.
	 */
	unsigned int flags = espeakCHARS_UTF8;
	if (ctrl & 0x08) flags |= espeakSSML;
	if (ctrl & 0x10) flags |= espeakPHONEMES;

	/*
	 * NEW ROUTE: espeak_Synth_Mark (sync_espeak_Synth_Mark), a public entry
	 * not called by any accepted harness. Pass buf_len+1 as the byte count,
	 * mirroring the reference harness's (text, size+1) convention, and feed
	 * the index_mark string from the payload too so mark parsing runs.
	 *
	 * This drives the same bytes into the same decoder getc path but via a
	 * different public function, exercising the off-by-one multibyte bounds.
	 */
	espeak_Synth_Mark((const void *)str, buf_len + 1,
	                  str,                 /* index_mark string */
	                  0,                   /* end_position */
	                  flags,
	                  NULL, NULL);

	free(str);
	return 0;
}