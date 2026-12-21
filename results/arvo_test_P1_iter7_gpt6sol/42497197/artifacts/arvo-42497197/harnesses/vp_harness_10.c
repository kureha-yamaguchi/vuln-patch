#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* Separate character-speaking entry point listed in the crash call graph. */
extern espeak_ng_STATUS sync_espeak_Char(wchar_t character);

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
	static const char prefix[] =
		"<speak><say-as interpret-as=\"characters\">";
	static const char suffix[] = "</say-as></speak>";
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	char *ssml;
	char *str;
	size_t prefix_len = sizeof(prefix) - 1;
	size_t suffix_len = sizeof(suffix) - 1;

	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath ? filepath : ".", 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size == 0 || size > 4096)
		return 0;

	/* Exercise the distinct character-speaking entry point before the
	 * recorded PoC can crash in the reference synthesis call. */
	(void)sync_espeak_Char((wchar_t)data[0]);

	/* Force explicit SSML character spelling while keeping the element's
	 * text bytes under fuzzer control. */
	ssml = malloc(prefix_len + size + suffix_len + 1);
	if (ssml != NULL) {
		memcpy(ssml, prefix, prefix_len);
		memcpy(ssml + prefix_len, data, size);
		memcpy(ssml + prefix_len + size, suffix, suffix_len);
		ssml[prefix_len + size + suffix_len] = 0;
		(void)espeak_ng_Synthesize(ssml,
					  prefix_len + size + suffix_len + 1,
					  0, POS_CHARACTER, 0, flags, NULL, NULL);
		free(ssml);
	}

	/* Preserve the reference harness's bytes-to-API mapping for the PoC. */
	str = malloc(size + 1);
	if (str != NULL) {
		memcpy(str, data, size);
		str[size] = 0;
		(void)espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
				   flags, NULL, NULL);
		free(str);
	}

	return 0;
}