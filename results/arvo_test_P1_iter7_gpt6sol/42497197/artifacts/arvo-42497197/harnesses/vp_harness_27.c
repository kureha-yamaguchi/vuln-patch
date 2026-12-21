#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* Declared in the project's speech.c; use the marked synthesis route
 * before the reference harness's synthesis call. */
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
	static const char prefix[] = "<speak><mark name=\"p\"/>a";
	static const char suffix[] = " </speak>";
	char marked[sizeof(prefix) + 6 + sizeof(suffix)];
	size_t i, n, start;
	char *str;

	if (size > 8192)
		return 0;

	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* An ASCII-only, fuzz-owned word ends at a fixed separator. This
	 * exercises ordinary end-of-word rules through marked synthesis
	 * without sending arbitrary bytes through the UTF-8 decoder first. */
	memcpy(marked, prefix, sizeof(prefix) - 1);
	n = sizeof(prefix) - 1;
	start = size ? (size_t)data[0] % size : 0;
	for (i = start; i < size && n < sizeof(prefix) - 1 + 6; i++) {
		uint8_t c = data[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
			marked[n++] = (char)c;
	}
	memcpy(marked + n, suffix, sizeof(suffix));
	sync_espeak_Synth_Mark(0, marked, "p", 0,
			      espeakCHARS_UTF8 | espeakSSML, NULL);

	/* Preserve the reference target's exact input bytes, terminator,
	 * reported size and flags for the recorded PoC. Extra inaccessible-
	 * to-the-API padding accommodates decoder lookahead past the NUL. */
	str = malloc(size + 1 + 64);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	memset(str + size, 0, 65);
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
		     espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
		     NULL, NULL);
	free(str);
	return 0;
}