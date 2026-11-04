#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stddef.h>
#include <stdio.h>

/*
 * H3 harness: enter the decoder through espeak_ng_Synthesize with an explicit
 * size. Synthesize() then runs text_decoder_decode_string_multibyte(), which
 * sets up decoder->end, and the UTF-8 getc callback.
 *
 * New route: espeak_ng_SetParameter(espeakPUNCTUATION, ...). This turns on
 * punctuation announcement, so ReadClause -> AnnouncePunctuation -> GetC asks
 * for extra characters near the end of the buffer.
 *
 * The bytes-to-API mapping is the same as the reference harness: a malloc'd,
 * NUL-terminated copy of the input, with size+1 passed. Mode selectors are
 * derived from the bytes; the text itself is never re-encoded.
 */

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
	(void) argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Derive selectors from the input without altering the text bytes. */
	unsigned int h = (unsigned int)size;
	for (size_t i = 0; i < size; i++)
		h = h * 31u + data[i];

	/* Punctuation announcement mode: none / all / some. */
	int punct_mode;
	switch (h % 3u) {
	case 0: punct_mode = espeakPUNCT_ALL; break;
	case 1: punct_mode = espeakPUNCT_SOME; break;
	default: punct_mode = espeakPUNCT_NONE; break;
	}

	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/*
	 * New route: enable punctuation announcement so GetC is also driven from
	 * AnnouncePunctuation while the decoder is near its end bound.
	 */
	espeak_ng_SetParameter(espeakPUNCTUATION, punct_mode, 0);

	/* Anchor: same mapping and flags as the reference harness, via espeak_ng_Synthesize. */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	espeak_ng_Synthesize(str, size + 1, 0, POS_CHARACTER, 0,
	                     synth_flags, NULL, NULL);

	/*
	 * Explore: drive the same bytes again through different decode-setup
	 * options. Plain UTF-8 without SSML/phoneme parsing makes the clause
	 * reader consume raw bytes directly. CHARS_AUTO selects the auto decoder,
	 * whose UTF-8 path shares the same bounds assumption. A fuzz-derived
	 * end position exercises the early CLAUSE_EOF exit in ReadClause.
	 */
	unsigned int alt_flags;
	switch ((h >> 4) & 3u) {
	case 0: alt_flags = espeakCHARS_UTF8; break;
	case 1: alt_flags = espeakCHARS_AUTO; break;
	case 2: alt_flags = espeakCHARS_UTF8 | espeakSSML; break;
	default: alt_flags = espeakCHARS_AUTO | espeakPHONEMES; break;
	}
	unsigned int end_pos = (h >> 8) & 1u ? (unsigned int)((h >> 9) % (size + 2)) : 0;

	espeak_ng_Synthesize(str, size + 1, 0, POS_CHARACTER, end_pos,
	                     alt_flags, NULL, NULL);

	/* Restore a deterministic default for the next input. */
	espeak_ng_SetParameter(espeakPUNCTUATION, espeakPUNCT_NONE, 0);

	free(str);
	return 0;
}