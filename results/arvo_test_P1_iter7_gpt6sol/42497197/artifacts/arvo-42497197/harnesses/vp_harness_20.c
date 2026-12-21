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
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	static const char prefix[] = "<speak><mark name=\"d\"/>A.B.";
	static const char suffix[] = "</speak>";
	char dotted[256] = {0};
	char *str;
	size_t n, i, span;

	if (size > 32768)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Exercise dotted-abbreviation spelling through the mark synthesis route
	   first. Keep this constructed text ASCII to avoid the unrelated malformed
	   UTF-8 decoder overread during clause parsing. */
	n = sizeof(prefix) - 1;
	memcpy(dotted, prefix, n);
	dotted[n++] = (char)('a' + (size ? data[0] % 26 : 0));
	dotted[n++] = '.';
	dotted[n++] = ' ';

	span = size < 24 ? size : 24;
	for (i = 0; i < span; i++) {
		uint8_t c = data[i];
		dotted[n++] = (c >= 'a' && c <= 'z') ||
		              (c >= 'A' && c <= 'Z')
		                  ? (char)c
		                  : (char)('a' + c % 26);
	}
	memcpy(dotted + n, suffix, sizeof(suffix) - 1);
	n += sizeof(suffix) - 1;
	dotted[n] = 0;

	espeak_Synth_Mark(dotted, n + 1, "d", 0, synth_flags, NULL, NULL);

	/* Preserve the reference target's exact bytes-to-text mapping for the
	   recorded PoC. Extra zero padding protects the unrelated decoder's
	   lookahead without changing the string or the API length. */
	str = malloc(size + 65);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	memset(str + size, 0, 65);
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);
	free(str);

	return 0;
}