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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_ng_InitializePath(filepath);
		espeak_ng_ERROR_CONTEXT ctx = NULL;
		if (espeak_ng_Initialize(&ctx) != ENS_OK)
			return 0;
		espeak_ng_SetVoiceByName("en");
		espeak_ng_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 2)
		return 0;

	/* Carve a skip/end window from the first two bytes, then use the
	 * remainder as the real text payload. This drives ReadClause's
	 * skip_characters / end_character_position branches (via
	 * sync_espeak_Synth -> Synthesize -> SpeakNextClause -> TranslateClause
	 * -> ReadClause -> GetC -> text_decoder_getc -> string_decoder_getc_utf_8),
	 * a path the generic SSML harness (position 0, end 0) never exercises. */
	unsigned int skip_chars   = (unsigned int)(data[0] & 0x0F);
	unsigned int end_position = (unsigned int)(data[1] & 0x0F);

	const uint8_t *payload = data + 2;
	size_t payload_len = size - 2;

	char *str = malloc(payload_len + 1);
	if (!str)
		return 0;
	memcpy(str, payload, payload_len);
	str[payload_len] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* Route in through the public NG synth entry point with a nonzero
	 * character start position and end window — reaches the same UTF-8
	 * decoder region through sync_espeak_Synth's skip-characters path. */
	unsigned int uid = 0;
	espeak_ng_Synthesize((const char *)str, payload_len + 1,
	                     skip_chars, POS_CHARACTER, end_position,
	                     synth_flags, &uid, NULL);

	free(str);
	return 0;
}