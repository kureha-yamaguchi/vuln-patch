#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* Declared as a route into synthesis in this checkout. */
extern espeak_ng_STATUS sync_espeak_Key(const char *key);

static int initialized;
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
	static const char dotted[] = "a.b.c. ";
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	size_t span, dotted_size;
	char key[2] = { 'a', 0 };
	char *variant;
	char *str;

	if (size > 4096)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Exercise a separate synthesis entry point before the anchored call. */
	if (size != 0 && data[0] >= 'A' && data[0] <= 'Z')
		key[0] = (char)data[0];
	else if (size != 0 && data[0] >= 'a' && data[0] <= 'z')
		key[0] = (char)data[0];
	sync_espeak_Key(key);

	/* Enter the dotted-abbreviation branch before parsing adjacent fuzz text. */
	span = size < 16 ? size : 16;
	dotted_size = sizeof(dotted) - 1 + span;
	variant = calloc(dotted_size + 1 + 256, 1);
	if (variant == NULL)
		return 0;
	memcpy(variant, dotted, sizeof(dotted) - 1);
	if (span != 0)
		memcpy(variant + sizeof(dotted) - 1, data, span);
	espeak_Synth(variant, dotted_size + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);
	free(variant);

	/*
	 * Preserve the reference harness's exact bytes-to-string mapping and
	 * API length. Extra zeroed storage after the terminator prevents an
	 * unrelated UTF-8 decoder lookahead from crossing our allocation.
	 */
	str = calloc(size + 1 + 256, 1);
	if (str == NULL)
		return 0;
	if (size != 0)
		memcpy(str, data, size);
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);
	free(str);

	return 0;
}