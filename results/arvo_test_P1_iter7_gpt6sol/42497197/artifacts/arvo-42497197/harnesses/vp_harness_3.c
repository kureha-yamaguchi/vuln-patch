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
	char *str;
	char variant[2 + 48 + 2];
	size_t i, used;

	if (size > 4096)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * Preserve the reference harness's input string, size and API flags.
	 * Extra zeroed storage after its terminator prevents an incomplete
	 * trailing UTF-8 sequence from reading past the allocation.
	 */
	str = calloc(size + 17, 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
	             espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
	             NULL, NULL);
	free(str);

	/*
	 * Exercise ordinary two-character rule selection on a separate,
	 * ASCII-only word. Copy qualifying fuzz bytes verbatim: malformed
	 * multibyte text must not divert this call into the UTF-8 decoder.
	 */
	variant[0] = 't';
	variant[1] = 'h';
	used = 2;
	for (i = 0; i < size && used < 2 + 48; ++i) {
		uint8_t c = data[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
			variant[used++] = (char)c;
	}
	variant[used++] = ' ';
	variant[used] = 0;

	espeak_ng_Synthesize(variant, used + 1, 0, POS_CHARACTER, 0,
	                     espeakCHARS_UTF8, NULL, NULL);
	return 0;
}