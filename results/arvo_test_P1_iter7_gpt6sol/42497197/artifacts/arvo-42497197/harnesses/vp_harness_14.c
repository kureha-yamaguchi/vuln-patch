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
	size_t i, letter_pos, n;
	char dotted[64];
	char *str;
	const int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	if (size == 0 || size > 4096)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Select a fuzz-owned single-letter token without feeding malformed
	 * UTF-8 to the decoder on the dotted-abbreviation route. */
	letter_pos = size;
	for (i = 0; i < size; i++) {
		if ((data[i] >= 'A' && data[i] <= 'Z') ||
		    (data[i] >= 'a' && data[i] <= 'z')) {
			letter_pos = i;
			break;
		}
	}
	if (letter_pos == size)
		return 0;

	/* The first one-character word enters dotted-abbreviation handling;
	 * the middle letter and following adjacent text come from the input. */
	memcpy(dotted, "Q.", 2);
	dotted[2] = (char)data[letter_pos];
	memcpy(dotted + 3, ".Z. ", 4);
	n = 7;
	for (i = letter_pos; i < size && n < sizeof(dotted) - 1; i++) {
		if (data[i] < ' ' || data[i] > '~')
			break;
		dotted[n++] = (char)data[i];
	}
	dotted[n] = 0;

	espeak_Synth(dotted, n + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);
	espeak_Key(dotted);

	/* Preserve the reference target's byte-for-byte text and API arguments.
	 * Initialized space beyond the terminator accommodates decoder lookahead
	 * without changing the NUL-terminated input presented to the API. */
	str = calloc(size + 17, 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);
	free(str);

	return 0;
}