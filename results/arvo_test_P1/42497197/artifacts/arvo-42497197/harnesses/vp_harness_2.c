#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stdio.h>
#include <stddef.h>

static int initialized = 0;
static int voice_switched = 0;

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
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Languages whose *_rules carry their own letter groups; the
 * pre-rule back-scan in IsLetterGroup depends on the group string
 * lengths, so different dictionaries give different overrun widths. */
static const char *const kVoices[] = {
	"de", "fr", "es", "ru", "el", "pl", "nl", "it", "hi", "vi", "cs", "hu"
};

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Restore the default voice if a previous iteration switched it,
	 * so the anchored route sees the same translator state as the
	 * reference harness. */
	if (voice_switched) {
		espeak_SetVoiceByName("en");
		voice_switched = 0;
	}

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	char *str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* 1) New route: same bytes, same flags, but through the index-mark
	 *    entry point (sync_espeak_Synth_Mark -> Synthesize -> ...). */
	espeak_Synth_Mark((char *) str, size + 1, NULL, 0, synth_flags, NULL, NULL);

	/* 2) Key route: sync_espeak_Key -> (single char) sync_espeak_Char
	 *    or Synthesize with plain-text flags (no SSML / phoneme input). */
	if (size > 0 && size < 512) {
		memcpy(str, data, size);
		str[size] = 0;
		espeak_Key(str);
	}

	/* 3) Same text, spelled-letter paths under another language's
	 *    letter groups: different dictionaries => different group
	 *    strings for IsLetterGroup's pre-rule scan. */
	if (size > 0) {
		const char *v = kVoices[data[size - 1] % (sizeof(kVoices) / sizeof(kVoices[0]))];
		if (espeak_SetVoiceByName(v) == EE_OK) {
			voice_switched = 1;
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth((char *) str, size + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			if (size < 512) {
				memcpy(str, data, size);
				str[size] = 0;
				espeak_Key(str);
			}
		}
	}

	free(str);
	return 0;
}