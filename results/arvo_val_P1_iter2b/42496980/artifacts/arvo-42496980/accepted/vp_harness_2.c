#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stddef.h>
#include <stdio.h>

/*
 * Harness probing the UTF-8 string decoder overread in
 * string_decoder_getc_utf_8 (reached via GetC/ReadClause/TranslateClause).
 *
 * Route differs from the reference harness:
 *   1) espeak_ng_Synthesize() is called directly (new public entry point),
 *      with the exact same bytes->NUL-terminated-string mapping and flags as
 *      the reference harness, so the recorded PoC stays a valid seed.
 *   2) On a fixed build execution continues into espeak_Synth_Mark()
 *      (sync_espeak_Synth_Mark -> Synthesize), a sibling entry point into the
 *      same decoder/ReadClause path, then a second espeak_ng_Synthesize with
 *      different position/end_position (character-skip / end-of-text logic in
 *      ReadClause, which calls GetC around clause boundaries), and finally the
 *      plain-text (non-SSML) mode.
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
	(void)argc;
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

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	unsigned int uid = 0;

	/* Route 1: direct espeak_ng_Synthesize, same mapping as reference. */
	espeak_ng_Synthesize(str, size + 1, 0, POS_CHARACTER, 0,
	                     synth_flags, &uid, NULL);

	/* Route 2: sibling entry point via index mark (sync_espeak_Synth_Mark). */
	espeak_Synth_Mark(str, size + 1, "m", 0, synth_flags, &uid, NULL);

	/* Route 3: character-skip and end-position handling in ReadClause,
	 * which ungets/reads characters around clause boundaries. */
	unsigned int skip = (unsigned int)(size > 0 ? (data[0] % 8) : 0);
	unsigned int endpos = (unsigned int)(size > 1 ? (data[size - 1] % 16) : 0);
	espeak_ng_Synthesize(str, size + 1, skip, POS_CHARACTER, endpos,
	                     synth_flags, &uid, NULL);

	/* Route 4: plain UTF-8 text without SSML/phoneme parsing. */
	espeak_ng_Synthesize(str, size + 1, 0, POS_WORD, 0,
	                     espeakCHARS_UTF8, &uid, NULL);

	free(str);
	return 0;
}