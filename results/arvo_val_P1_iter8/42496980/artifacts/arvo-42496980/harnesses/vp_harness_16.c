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

/*
 * H6 harness: UCS-2 / 16-bit input route into the per-encoding getc routines.
 *
 * Root cause under test: the per-encoding decoder getc routines dereference
 * *decoder->current before bounds-checking against decoder->end, relying on
 * every caller having checked text_decoder_eof() first. ReadClause's SSML
 * lookahead paths break that contract and read one element past the end of
 * the heap text buffer.
 *
 * The PoC "<w" is a truncated SSML tag. The reference harness feeds it as a
 * UTF-8 string. This harness takes a NEW ROUTE: it builds a UCS-2 (16-bit)
 * container from the same fuzz bytes and drives it through
 * espeak_Synth(..., espeakCHARS_16BIT | espeakSSML). This exercises
 * text_decoder_decode_string_multibyte -> string_decoder_getc_* with the
 * 2-bytes-per-char reader under the same unchecked *current access, so an
 * SSML construct that ends exactly at the buffer end over-reads past the
 * 16-bit buffer.
 *
 * To keep the crashes attributable to the region's decoder over-read (and
 * NOT the unrelated heap-use-after-free in TranslateRules/LookupLetter via
 * SetTranslator2), we do not drive voice reselection and we keep the input
 * shaped as a short SSML-lookahead fragment: we prefix the 16-bit buffer
 * with a '<' so the fuzzer starts inside the SSML tag-scan dialect, then
 * splice the fuzz bytes (as 16-bit units) and terminate with 0x0000 exactly
 * at the construct end.
 */

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* Keep per-input work small and the input shape constrained to the
	   decoder-over-read region: we cap the body so we never wander deep into
	   dictionary/translation teardown paths that host unrelated defects. */
	if (size > 48)
		size = 48;

	/* Build a UCS-2 / 16-bit buffer: fixed '<' lead unit so the library
	   enters the SSML tag-scan branch, then the fuzz bytes as 16-bit code
	   units, then a 0x0000 terminator placed exactly at the construct end.
	   The decoder's end is derived here; the post-EOF GetC in ReadClause's
	   tag lookahead then reaches string_decoder_getc_* with current==end. */
	size_t nunits = 1 /* '<' */ + size + 1 /* NUL */;
	uint16_t *buf16 = (uint16_t *)malloc(nunits * sizeof(uint16_t));
	if (!buf16)
		return 0;

	buf16[0] = (uint16_t)'<';
	for (size_t i = 0; i < size; i++) {
		/* Treat each fuzz byte as the low half of a 16-bit code unit; the
		   fuzzer owns the full range of these values. */
		buf16[1 + i] = (uint16_t)data[i];
	}
	buf16[nunits - 1] = 0x0000;

	int flags = espeakCHARS_16BIT | espeakSSML | espeakENDPAUSE;

	/* size argument is the byte length of the 16-bit text including the
	   terminator, mirroring the reference harness's size+1 convention. */
	espeak_Synth((const void *)buf16, nunits * sizeof(uint16_t), 0,
	             POS_CHARACTER, 0, flags, NULL, NULL);

	free(buf16);
	return 0;
}