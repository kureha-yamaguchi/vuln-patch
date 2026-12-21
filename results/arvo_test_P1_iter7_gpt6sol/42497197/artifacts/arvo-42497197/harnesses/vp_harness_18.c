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
	if (argv != NULL && *argv != NULL && (*argv)[0] != NULL) {
		char *path = strdup((*argv)[0]);
		if (path != NULL)
			filepath = dirname(path);
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	const char *letters = "abcdefghijklmnopqrstuvwxyz";
	char dotted[128] = {0};
	size_t used = 0;
	size_t i;
	char *str;

	if (size > 8192)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Exercise dotted-abbreviation spelling under a selected English voice
	 * before replaying the unmodified input through the reference route.
	 * Every character in this constructed text is ASCII, so mutations cannot
	 * strand the UTF-8 decoder at the end of the dotted input. */
	espeak_SetVoiceByName(size != 0 && (data[0] & 1) ? "en-us" : "en-gb");

	dotted[used++] = 'a';
	dotted[used++] = '.';
	for (i = 0; i < size && i < 12; i++) {
		dotted[used++] = letters[data[i] % 26];
		dotted[used++] = '.';
	}
	dotted[used++] = 'b';
	dotted[used++] = '.';
	dotted[used++] = ' ';
	for (i = 12; i < size && i < 20; i++)
		dotted[used++] = letters[data[i] % 26];
	dotted[used] = '\0';

	espeak_Synth(dotted, used + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	/* Restore the reference voice and bytes-to-API mapping. Extra zero
	 * padding is outside the supplied string and accommodates decoder
	 * lookahead on mutated, incomplete UTF-8 sequences. */
	espeak_SetVoiceByName("en");
	str = malloc(size + 64);
	if (str == NULL)
		return 0;
	memset(str, 0, size + 64);
	if (size != 0)
		memcpy(str, data, size);
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);
	free(str);

	return 0;
}