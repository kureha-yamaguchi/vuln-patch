#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* Declared in the project's translation code. */
extern int IsAlpha(unsigned int c);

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
	char word[52];
	const void *textptr;
	char *str;
	size_t i, n;
	const int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	if (size == 0 || size > 8192)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		(void)espeak_ng_SetVoiceByName("en");
		initialized = 1;
	}

	/*
	 * Exercise ordinary-word rules with fuzz-selected letters immediately
	 * before a fixed space. Use the 8-bit text mode here so arbitrary seed
	 * bytes cannot enter the UTF-8 decoder on this additional route.
	 */
	n = size < 48 ? size : 48;
	word[0] = 'a';
	for (i = 0; i < n; i++) {
		unsigned int c = data[i] & 0x7f;
		word[i + 1] = IsAlpha(c) ? (char)c : 'a';
	}
	word[n + 1] = ' ';
	word[n + 2] = '.';
	word[n + 3] = '\0';

	textptr = word;
	(void)espeak_TextToPhonemes(&textptr, espeakCHARS_8BIT, 0);

	/* Preserve the reference harness's mapping for the recorded PoC. */
	str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = '\0';
	(void)espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
	                   synth_flags, NULL, NULL);
	free(str);

	return 0;
}