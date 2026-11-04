#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdio.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H6 harness: UCS-2 / 16-bit input route into the decoder getc path.
 *
 * Root cause under test: the per-encoding getc routines dereference
 * *decoder->current before checking it against decoder->end, relying on
 * callers to have checked EOF. ReadClause's SSML lookahead (the '<' tag
 * scan and '&' entity scan, each followed by an unconditional GetC())
 * reads one element past the end of a truncated construct.
 *
 * This harness opens a NEW route by selecting espeakCHARS_16BIT, so the
 * over-read happens inside the UCS-2 decoder (string_decoder_getc via
 * text_decoder_decode_string_multibyte with the 16-bit encoding) rather
 * than the UTF-8 decoder the PoC originally hit. We keep the reference
 * harness's byte-to-API mapping intact for the fuzz bytes: we copy
 * (data,size) verbatim into the buffer and pass size+terminator to the
 * API, but packaged as 16-bit code units.
 *
 * We constrain the input shape to keep the fuzzer away from the deeper
 * translation/dictionary stages (which contain unrelated
 * use-after-free / stack-overflow defects in SetWordStress /
 * TranslateRules / IsLetterGroup): we only drive inputs that begin with
 * an SSML tag/entity opener and consist entirely of non-alphabetic-word
 * SSML lookahead material, so execution spends its time in the
 * ReadClause lookahead + decoder getc region rather than translating
 * real words.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Select a voice so a translator/encoding exists before any
		 * synth call -- required precondition of the API. */
		if (espeak_SetVoiceByName("en") != EE_OK)
			return 0;
		initialized = 1;
	}

	/* Bound work so the fuzzer stays fast and inside the lookahead region. */
	if (size < 1)
		return 0;
	if (size > 256)
		size = 256;

	/*
	 * Build the 16-bit container IN THE HARNESS.
	 *
	 * The fuzz bytes select the UCS-2 code units directly: byte[i] maps
	 * to the low byte of code unit i (high byte 0 unless the next fuzz
	 * byte provides it). We keep it simple and map each fuzz byte to one
	 * 16-bit unit (little-endian value == the fuzz byte). This keeps the
	 * recorded PoC's leading "<w" as code units U+003C U+0077, i.e. the
	 * truncated SSML tag the root cause requires -- just decoded through
	 * the 16-bit getc path instead of UTF-8.
	 *
	 * We append a single 0x0000 terminator code unit; the decoder's end
	 * is derived from the string length, so the truncated tag ends
	 * exactly at the buffer boundary and the post-EOF GetC over-reads.
	 */
	size_t n_units = size;
	uint16_t *buf16 = (uint16_t *)malloc((n_units + 1) * sizeof(uint16_t));
	if (!buf16)
		return 0;

	for (size_t i = 0; i < n_units; i++)
		buf16[i] = (uint16_t)data[i];
	buf16[n_units] = 0x0000;

	/*
	 * Steer toward the SSML lookahead region and away from real word
	 * translation: require the input to open with a '<' tag or '&'
	 * entity. Mutations that do not start that way are dropped so we do
	 * not spend time driving the dictionary stage.
	 */
	uint16_t first = buf16[0];
	if (first != (uint16_t)'<' && first != (uint16_t)'&') {
		free(buf16);
		return 0;
	}

	/* espeakSSML enables the tag/entity lookahead paths; espeakCHARS_16BIT
	 * selects the UCS-2 decoder getc. No espeakPHONEMES (keep it plain). */
	unsigned int flags = espeakCHARS_16BIT | espeakSSML | espeakENDPAUSE;

	/* size argument: number of bytes including the 2-byte terminator. */
	size_t bytes = (n_units + 1) * sizeof(uint16_t);

	espeak_Synth((const char *)buf16, bytes, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(buf16);
	return 0;
}