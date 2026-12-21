#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* Declared in the supplied speech.c excerpt. */
extern espeak_ng_STATUS sync_espeak_Synth_Mark(
	unsigned int unique_identifier, const void *text,
	const char *index_mark, unsigned int end_position,
	unsigned int flags, void *user_data);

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
	static const char prefix[] = "<mark name=\"m\"/>A.B.C. ";
	static const char suffix[] = " D.E.";
	char dotted[160] = {0};
	char *str;
	size_t used, i;

	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * Exercise dotted-abbreviation translation through the mark synthesis
	 * entry point before replaying the original text. Keep this constructed
	 * input ASCII so malformed UTF-8 cannot divert it into the decoder bug.
	 */
	memcpy(dotted, prefix, sizeof(prefix) - 1);
	used = sizeof(prefix) - 1;
	for (i = 0; i < size && i < 16; i++)
		dotted[used++] = (char)('a' + data[i] % 26);
	memcpy(dotted + used, suffix, sizeof(suffix));

	sync_espeak_Synth_Mark(0, dotted, "m", 0, synth_flags, NULL);

	/*
	 * Preserve the reference target's complete bytes-to-API mapping and
	 * size argument. Extra zeroed allocation after the terminator protects
	 * against the unrelated decoder read past a short UTF-8 input.
	 */
	if (size > SIZE_MAX - 65)
		return 0;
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