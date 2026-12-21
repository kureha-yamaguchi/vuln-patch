#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* The signature is provided for this route in the project material. */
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
	static const char prefix[] = "<speak><mark name=\"x\"/>";
	static const char suffix[] = " .</speak>";
	char marked[sizeof(prefix) + 64 + sizeof(suffix)];
	char *str;
	size_t length, i, offset;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size == 0 || size > 8192)
		return 0;

	/*
	 * Exercise the marked-synthesis route before the anchored call. Keep
	 * this route ASCII-only so malformed UTF-8 cannot fail in ReadClause
	 * before dictionary rule matching. The fuzz bytes select the letters
	 * and the position of the fixed word boundary.
	 */
	length = data[0] % 64;
	if (length > size - 1)
		length = size - 1;

	offset = sizeof(prefix) - 1;
	memcpy(marked, prefix, offset);
	for (i = 0; i < length; ++i) {
		uint8_t c = data[i + 1];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
			marked[offset++] = (char)c;
		else
			marked[offset++] = (char)('a' + c % 26);
	}
	memcpy(marked + offset, suffix, sizeof(suffix));

	sync_espeak_Synth_Mark(0, marked, "x", 0,
			       espeakCHARS_UTF8 | espeakSSML, NULL);

	/* Preserve the reference harness's bytes-to-API mapping for the PoC. */
	str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
		     espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
		     NULL, NULL);
	free(str);

	return 0;
}