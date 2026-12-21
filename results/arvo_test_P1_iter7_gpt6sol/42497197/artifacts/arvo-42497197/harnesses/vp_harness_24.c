#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* Declared in the supplied speech.c excerpt. */
extern espeak_ng_STATUS sync_espeak_Synth(
	unsigned int unique_identifier, const void *text,
	unsigned int position, espeak_POSITION_TYPE position_type,
	unsigned int end_position, unsigned int flags, void *user_data);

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
	char word[260];
	size_t word_len, i;
	char *str;
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * Exercise ordinary dictionary rules before the PoC-anchored call.
	 * Keep this separate input ASCII-only: malformed UTF-8 in a marked
	 * input would test the decoder rather than post-rule matching.
	 * The first fuzz byte controls the entire 0..255 word-length range.
	 */
	word_len = size > 1 ? size - 1 : 0;
	if (size != 0 && word_len > data[0])
		word_len = data[0];

	word[0] = 'a';
	for (i = 0; i < word_len; ++i) {
		unsigned char c = data[i + 1];
		if (c >= 'A' && c <= 'Z')
			c = (unsigned char)(c - 'A' + 'a');
		else if (c < 'a' || c > 'z')
			c = (unsigned char)('a' + c % 26);
		word[i + 1] = (char)c;
	}
	word[word_len + 1] = ' ';
	word[word_len + 2] = '.';
	word[word_len + 3] = '\0';

	sync_espeak_Synth(0, word, 0, POS_CHARACTER, 0,
	                  espeakCHARS_UTF8, NULL);

	/* Preserve the reference harness's raw bytes-to-API mapping. */
	if (size == SIZE_MAX)
		return 0;
	str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);
	free(str);

	return 0;
}