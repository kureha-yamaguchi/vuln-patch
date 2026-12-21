#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

static int initialized;
static int anchor_used;
static char *filepath;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	char dotted[64];
	size_t n = 0;
	size_t offset = 0;
	size_t i;
	int run_anchor;

	if (size > 8192)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Start with single-letter dot-separated words. Encode each selected
	 * fuzz byte as one valid Latin-Extended UTF-8 character, so mutations
	 * exercise letter pronunciation without malformed UTF-8 reaching the
	 * unrelated clause-input decoder. */
	memcpy(dotted, "A.B.C.", 6);
	n = 6;
	if (size >= 2)
		offset = (((size_t)data[0] << 8) | data[1]) % size;
	for (i = 0; i < 8 && i < size; ++i) {
		unsigned int letter = 0x100u + data[(offset + i) % size];
		dotted[n++] = (char)(0xc0u | (letter >> 6));
		dotted[n++] = (char)(0x80u | (letter & 0x3fu));
		dotted[n++] = '.';
	}
	dotted[n] = 0;

	/* Capital announcements make this a distinct spelling-mode route
	 * through the dotted-abbreviation translation. */
	espeak_SetParameter(espeakCAPITALS, 1, 0);
	espeak_Synth(dotted, n + 1, 0, POS_CHARACTER, 0, flags, NULL, NULL);
	espeak_SetParameter(espeakCAPITALS, 0, 0);

	/* Preserve the reference harness's exact bytes-to-API mapping for the
	 * initial PoC. Later raw calls are limited to short ASCII text; the
	 * dotted route above continues to use mutations of every input. */
	run_anchor = !anchor_used;
	anchor_used = 1;
	if (!run_anchor && size <= 128) {
		run_anchor = 1;
		for (i = 0; i < size; ++i) {
			if (data[i] >= 0x80) {
				run_anchor = 0;
				break;
			}
		}
	}
	if (run_anchor) {
		char *str = malloc(size + 1);
		if (str == NULL)
			return 0;
		memcpy(str, data, size);
		str[size] = 0;
		espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
		             flags, NULL, NULL);
		free(str);
	}

	return 0;
}