#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	(void) argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the reference harness's bytes->API mapping so the recorded PoC
	 * stays a valid seed: a NUL-terminated copy passed to espeak_Synth. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* Divergence from the reference harness: we drive the *same* parsed
	 * input through several of the sibling public entry points that all
	 * funnel into TranslateClause -> ReadClause -> GetC ->
	 * text_decoder_getc -> string_decoder_getc_utf_8, each setting up the
	 * text decoder differently (different encodings, positions, phoneme
	 * output path). Each is another way to reach the UTF-8 decoder's
	 * current/end bounds assumption that the crash exercised. */

	/* Vary the position/end-position so skip_characters /
	 * end_character_position logic interacts with the decoder cursor:
	 * byte 0 (when present) seeds the start position, byte 1 the end. */
	unsigned int position = 0;
	unsigned int end_position = 0;
	if (size >= 1)
		position = (unsigned int)(data[0] & 0x07);
	if (size >= 2)
		end_position = (unsigned int)(data[1] & 0x07);

	/* Route 1: the anchor path, SSML + phonemes enabled (matches PoC). */
	espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
	             espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
	             NULL, NULL);

	/* Route 2: same bytes, but let espeak auto-detect the encoding.
	 * espeakCHARS_AUTO picks a decoder based on the byte content, so the
	 * decoder's current/end pointers get established over a different
	 * code path into string_decoder_getc_utf_8. */
	espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
	             espeakCHARS_AUTO | espeakSSML,
	             NULL, NULL);

	/* Route 3: raw 8-bit decode (espeakCHARS_8BIT) with a non-zero start
	 * position, forcing the skip-characters comparison against the decoder
	 * cursor while the clause is being read. */
	espeak_Synth((const char *)str, size + 1, position, POS_CHARACTER,
	             end_position,
	             espeakCHARS_8BIT | espeakPHONEMES,
	             NULL, NULL);

	/* Route 4: UTF-8 without SSML so the '<'/'&' branches in ReadClause
	 * are skipped and the decoder is advanced purely by GetC(), isolating
	 * the plain multibyte-tail bounds path in string_decoder_getc_utf_8. */
	espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
	             espeakCHARS_UTF8,
	             NULL, NULL);

	/* Route 5: the phonemes-only entry point. espeak_TextToPhonemes calls
	 * TranslateClause directly (per the call graph) and consumes the text
	 * through the same decoder, a different caller than SpeakNextClause. */
	{
		const void *tp = (const void *)str;
		/* textmode = espeakCHARS_UTF8, phonememode default 0 */
		const char *ph = espeak_TextToPhonemes(&tp, espeakCHARS_UTF8, 0);
		(void) ph;
	}

	free(str);
	return 0;
}