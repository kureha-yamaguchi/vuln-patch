#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stdio.h>
#include <stddef.h>

/*
 * H3 route: drive the decoder bounds setup (text_decoder_decode_string_multibyte,
 * reached from Synthesize) through espeak_ng_Synthesize directly, instead of the
 * espeak_Synth wrapper used by the reference harness.
 *
 * Main input mapping is the same as the reference harness: raw bytes, NUL
 * terminated, flags UTF8|PHONEMES|SSML. On the fixed build the harness then
 * re-drives the same bytes through other decoder set-ups:
 *   - explicit size of exactly `size` instead of size+1
 *   - plain-text mode (no SSML / phoneme parsing)
 *   - espeakCHARS_AUTO, which selects a different get() callback
 *   - a non-zero start / end character position carved from the input
 *   - espeak_TextToPhonemes over the same buffer
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		espeak_ng_SetVoiceByName("en");
		initialized = 1;
	}

	if (size > 4096)
		return 0;

	char *str = malloc(size + 1);
	if (!str)
		return 0;
	if (size)
		memcpy(str, data, size);
	str[size] = 0;

	/* Anchor: same bytes and flags as the reference, but entered through
	 * espeak_ng_Synthesize (sync mode -> sync_espeak_Synth -> Synthesize ->
	 * text_decoder_decode_string_multibyte). */
	unsigned int uid = 0;
	espeak_ng_Synthesize(str, size + 1, 0, POS_CHARACTER, 0,
	                     espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
	                     &uid, NULL);

	/* Explicit size equal to the payload length (no NUL counted). */
	espeak_ng_Synthesize(str, size, 0, POS_CHARACTER, 0,
	                     espeakCHARS_UTF8, NULL, NULL);

	/* Auto-detect encoding: a different decoder callback is installed by
	 * text_decoder_decode_string_multibyte. */
	espeak_ng_Synthesize(str, size + 1, 0, POS_CHARACTER, 0,
	                     espeakCHARS_AUTO | espeakSSML, NULL, NULL);

	/* Start / end character positions derived from the input itself, so the
	 * skip_characters / end_character_position checks in ReadClause interact
	 * with the decoder's end-of-buffer handling. */
	if (size >= 1) {
		unsigned int pos = data[size - 1] % (unsigned int)(size + 2);
		unsigned int endpos = data[0] % (unsigned int)(size + 2);
		espeak_POSITION_TYPE pt = (data[size - 1] & 1) ? POS_CHARACTER : POS_WORD;
		espeak_ng_Synthesize(str, size + 1, pos, pt, endpos,
		                     espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
	}

	/* Same bytes through the TextToPhonemes entry (TranslateClause ->
	 * ReadClause -> GetC on a freshly decoded buffer). */
	{
		const void *tp = str;
		int guard = 0;
		while (tp != NULL && guard++ < 64) {
			const char *ph = espeak_TextToPhonemes(&tp, espeakCHARS_UTF8, 0);
			if (ph == NULL)
				break;
		}
	}

	free(str);
	return 0;
}