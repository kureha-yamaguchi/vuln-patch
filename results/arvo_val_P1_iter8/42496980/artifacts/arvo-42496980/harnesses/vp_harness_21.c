#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stddef.h>
#include <stdio.h>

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
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* Same byte->string mapping as the reference harness. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* New route: sync_espeak_Synth_Mark -> Synthesize -> SpeakNextClause
	 * -> TranslateClause -> ReadClause -> GetC -> decoder getc. */
	espeak_Synth_Mark(str, size + 1, "m", 0, synth_flags, NULL, NULL);

	/* H6: same bytes as UCS-2 / 16-bit text with a 0x0000 terminator. */
	{
		size_t n16 = size / 2;
		uint16_t *buf16 = (uint16_t *)malloc((n16 + 1) * sizeof(uint16_t));
		if (buf16) {
			memcpy(buf16, data, n16 * sizeof(uint16_t));
			buf16[n16] = 0;
			espeak_Synth_Mark(buf16, (n16 + 1) * sizeof(uint16_t), NULL, 0,
			                  espeakCHARS_16BIT | espeakSSML, NULL, NULL);
			free(buf16);
		}
	}

	/* Anchored call, identical to the reference harness. */
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}