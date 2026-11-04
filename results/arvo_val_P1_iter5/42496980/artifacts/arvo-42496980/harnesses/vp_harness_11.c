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

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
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
	 * H4 route: drive UTF-8 text ending in a 0xE0 lead byte (3-byte branch)
	 * into the same decoder/getc path, but reach it via the
	 * espeak_ng_Synthesize / sync_espeak_Synth_Mark public entry points
	 * (not plain espeak_Synth used by the reference harness).
	 *
	 * We build the text buffer so its last two bytes are 0xE0 + one tail
	 * byte carved from the fuzz input: this steers the decoder into the
	 * 3-byte UTF-8 branch whose off-by-one `current + 2 >= end` check can
	 * read past end.  The fuzzer owns the rest of the bytes and can mutate
	 * the lead/tail class freely.
	 */

	if (size == 0)
		return 0;

	/* carve one control byte that selects the trailing tail byte */
	uint8_t tail = data[size - 1];

	/* Build a buffer: fuzz payload, then forced 0xE0 lead + one tail byte.
	 * The buffer is intentionally NUL-terminated so the decoder's end is
	 * computed just after the lead/tail, exercising the short-buffer case. */
	size_t paylen = size;
	size_t buflen = paylen + 2;
	char *str = malloc(buflen + 1);
	if (!str)
		return 0;
	memcpy(str, data, paylen);
	str[paylen]     = (char)0xE0;   /* 3-byte UTF-8 lead byte */
	str[paylen + 1] = (char)tail;   /* single trailing byte -> short sequence */
	str[buflen]     = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* Route 1: espeak_ng_Synthesize with explicit size (synchronous mode),
	 * which goes through sync_espeak_Synth -> Synthesize ->
	 * text_decoder_decode_string_multibyte -> SpeakNextClause -> ...
	 * -> GetC -> text_decoder_getc -> string_decoder_getc_utf_8. */
	espeak_ng_Synthesize(str, buflen + 1, 0, POS_CHARACTER, 0,
	                     synth_flags, NULL, NULL);

	/* Route 2 (new entry not used by prior harness): sync_espeak_Synth_Mark
	 * via its public wrapper espeak_Synth_Mark, feeding the same bytes with
	 * an index-mark so the Mark path through Synthesize is also exercised. */
	espeak_Synth_Mark(str, buflen + 1, "m", 0, 0, synth_flags, NULL, NULL);

	free(str);

	return 0;
}