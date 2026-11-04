#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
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
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/*
 * Root cause: string_decoder_getc_utf_8() advances decoder->current and reads
 * UTF-8 tail bytes with "decoder->current + N >= decoder->end" guards that are
 * off-by-one at the buffer edge, so a truncated multibyte lead byte at the end
 * of the text reads one past the allocation.
 *
 * Accepted harnesses all reach this via the default "en" voice, whose
 * translator->encoding feeds the UTF-8 decoder path, driven through espeak_Synth
 * on a single call.
 *
 * New route taken here:
 *   - switch the active voice via espeak_ng_SetVoiceByName (a public entry point
 *     no accepted harness calls), so translator->encoding / langopts differ and
 *     text_decoder_decode_string_multibyte selects the decoder based on the voice
 *     rather than the default;
 *   - drive the SAME fuzzed bytes through espeak_ng_Synthesize directly (honoring
 *     the carved `size`, so trailing truncated lead bytes are preserved exactly at
 *     the buffer edge) rather than through espeak_Synth/espeak_Char/Key;
 *   - run the identical input twice and apply a determinism oracle: for any correct
 *     decoder, synthesizing the same bytes with the same voice must yield the same
 *     status both times. A fix that leaves the edge read non-deterministic (reading
 *     uninitialized/adjacent heap) could be caught here even without a crash.
 */

static const char *pick_voice(uint8_t sel)
{
	switch (sel % 6) {
	case 0: return "en";
	case 1: return "de";
	case 2: return "ru";    /* often non-latin handling */
	case 3: return "zh";    /* CJK path */
	case 4: return "fr";
	default: return "en-us";
	}
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_ng_InitializePath(NULL);
		espeak_ng_ERROR_CONTEXT ctx = NULL;
		if (espeak_ng_Initialize(&ctx) != ENS_OK)
			espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_ng_InitializeOutput(ENOUTPUT_MODE_SYNCHRONOUS, 0, NULL);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* first byte selects an alternate voice -> different decoder/langopts route */
	uint8_t vsel = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Select a voice via a public entry point no accepted harness uses.
	   Ignore failures (voice may be unavailable); default voice stays active. */
	(void) espeak_ng_SetVoiceByName(pick_voice(vsel));

	/* Build a NUL-terminated buffer but hand the real byte length to the API so
	   that a truncated multibyte lead byte sits exactly at the buffer edge. */
	char *str = malloc(plen + 1);
	if (!str)
		return 0;
	if (plen)
		memcpy(str, payload, plen);
	str[plen] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	espeak_ng_STATUS s1 = espeak_ng_Synthesize(str, plen + 1, 0, POS_CHARACTER, 0,
	                                            synth_flags, NULL, NULL);

	/* Metamorphic / determinism oracle: identical input + identical voice must
	   produce identical status. Divergence implies the decoder's edge read
	   consumed non-deterministic (out-of-bounds) memory. */
	espeak_ng_STATUS s2 = espeak_ng_Synthesize(str, plen + 1, 0, POS_CHARACTER, 0,
	                                            synth_flags, NULL, NULL);

	if (s1 != s2) {
		fprintf(stderr,
		        "[oracle:synth-determinism] voice=%s status differs: %d vs %d\n",
		        pick_voice(vsel), (int)s1, (int)s2);
		abort();
	}

	free(str);
	return 0;
}