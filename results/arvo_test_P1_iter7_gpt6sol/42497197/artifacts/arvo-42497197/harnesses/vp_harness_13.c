#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* Declared in the supplied call graph; this is a separate synthesis route. */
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
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	const char prefix[] = "a.b.c.";
	const char suffix[] = ".d.e. ";
	size_t variant_size;
	char *variant;
	char *original;

	if (size == 0 || size > 8192)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * CheckDottedAbbrev can encounter the fixed single-letter tokens first.
	 * The next dotted token is an unmodified fuzz byte; the complete fuzz
	 * input remains adjacent text, allowing mutations to change context.
	 */
	variant_size = sizeof(prefix) - 1 + 1 + sizeof(suffix) - 1 + size;
	variant = malloc(variant_size + 1);
	original = malloc(size + 1);
	if (variant == NULL || original == NULL) {
		free(variant);
		free(original);
		return 0;
	}

	memcpy(variant, prefix, sizeof(prefix) - 1);
	variant[sizeof(prefix) - 1] = (char)data[0];
	memcpy(variant + sizeof(prefix), suffix, sizeof(suffix) - 1);
	memcpy(variant + sizeof(prefix) + sizeof(suffix) - 1, data, size);
	variant[variant_size] = 0;

	/* Exercise the distinct key-synthesis route before the anchored call. */
	sync_espeak_Key(variant);
	espeak_Synth(variant, variant_size + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	/* Preserve the reference harness's exact bytes-to-API mapping. */
	memcpy(original, data, size);
	original[size] = 0;
	espeak_Synth(original, size + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(original);
	free(variant);
	return 0;
}