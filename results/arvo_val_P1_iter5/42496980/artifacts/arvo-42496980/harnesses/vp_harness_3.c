#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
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

	if (size == 0)
		return 0;

	/*
	 * Build a buffer whose LAST bytes bias the UTF-8 string decoder into the
	 * 3-byte (0xE0) branch of string_decoder_getc_utf_8 while leaving only one
	 * trailing byte after the 0xE0 lead. The off-by-one `current + 2 >= end`
	 * check in that branch lets `current` advance past `end` when the buffer
	 * ends in "0xE0 <one byte>". The fuzzer owns the leading bytes; we splice
	 * in the controlling trailing lead-byte class so it starts inside the right
	 * dialect rather than having to rediscover it.
	 *
	 * We derive the trailing tail byte and whether to append it from fuzz bytes
	 * so libFuzzer can range over "0xE0 alone at end" vs "0xE0 + one tail byte".
	 */

	/* carve a control byte from the first fuzz byte; keep the rest as payload */
	uint8_t ctl = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* total buffer: payload + 0xE0 [+ optional one tail byte] */
	int append_tail = (ctl & 0x01);         /* decide 2-byte vs 1-byte tail end */
	uint8_t tail = (uint8_t)(0x80 | (ctl >> 1)); /* a value the fuzzer controls */

	size_t extra = append_tail ? 2 : 1;
	size_t total = plen + extra;

	char *str = malloc(total + 1);
	if (!str)
		return 0;
	if (plen)
		memcpy(str, payload, plen);
	str[plen] = (char)0xE0; /* 3-byte UTF-8 lead byte at (or near) end */
	if (append_tail)
		str[plen + 1] = (char)tail;
	str[total] = 0; /* NUL-terminate so string path has a valid stop too */

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/*
	 * NEW ROUTE 1: call espeak_ng_Synthesize directly with an EXPLICIT size
	 * (H3/H4 controlling field: decoder->end derives from this). This is a
	 * region entry point no accepted harness drives directly; it reaches
	 * sync_espeak_Synth -> Synthesize -> text_decoder_decode_string_multibyte
	 * -> SpeakNextClause -> ... -> string_decoder_getc_utf_8.
	 *
	 * Pass size WITHOUT the trailing NUL to make the decoder's end tighter:
	 * this stresses the off-by-one against the actual provided length rather
	 * than a strlen-derived one.
	 */
	espeak_ng_Synthesize((const void *)str, total, 0, POS_CHARACTER, 0,
	                     (unsigned int)synth_flags, NULL, NULL);

	/*
	 * NEW ROUTE 2 (only on a build where route 1 did not crash, i.e. the fixed
	 * build): feed the SAME bytes through the standard public espeak_Synth with
	 * NUL-terminated size+1 so a later harness / this one exercises both the
	 * explicit-size and the string paths into the same getc branch.
	 */
	espeak_Synth((const char *)str, total + 1, 0, POS_CHARACTER, 0,
	             (unsigned int)synth_flags, NULL, NULL);

	free(str);

	return 0;
}