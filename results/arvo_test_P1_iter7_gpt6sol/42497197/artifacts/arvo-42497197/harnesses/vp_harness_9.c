#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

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
	if (argc != NULL && argv != NULL && *argv != NULL && (*argv)[0] != NULL) {
		char *path = strdup((*argv)[0]);
		if (path != NULL)
			filepath = dirname(path);
	}
	return 0;
}

static void SynthesizeCharacters(const uint8_t *text, size_t length)
{
	static const char prefix[] =
		"<speak><say-as interpret-as=\"characters\">";
	static const char suffix[] = "</say-as></speak>";
	const size_t prefix_length = sizeof(prefix) - 1;
	const size_t suffix_length = sizeof(suffix) - 1;
	const size_t total = prefix_length + length + suffix_length;
	char *ssml = malloc(total + 1);

	if (ssml == NULL)
		return;

	memcpy(ssml, prefix, prefix_length);
	memcpy(ssml + prefix_length, text, length);
	memcpy(ssml + prefix_length + length, suffix, suffix_length);
	ssml[total] = 0;

	espeak_ng_Synthesize(ssml, total + 1, 0, POS_CHARACTER, 0,
	                     espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
	free(ssml);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *str;

	if (size == 0 || size > 4096)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Exercise explicit spelling before the anchored call can crash. An
	 * isolated fuzz-owned byte keeps the closing SSML tags reachable even
	 * when the rest of the seed contains NULs or malformed markup. */
	SynthesizeCharacters(data + (size > 55 ? 55 : size - 1), 1);

	/* Preserve the reference harness's bytes-to-API mapping exactly. */
	str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
	             NULL, NULL);
	free(str);

	/* On builds where the anchored call returns, also spell the full
	 * fuzz-owned text inside the explicit SSML element. */
	SynthesizeCharacters(data, size);
	return 0;
}