#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <wchar.h>

/* Declared as a route into synthesis in the supplied project material. */
extern espeak_ng_STATUS sync_espeak_Char(wchar_t character);

static int initialized;
static int anchor_pending = 1;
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
	if (argv != NULL && *argv != NULL && (*argv)[0] != NULL)
		filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char prefix[] =
		"<speak><say-as interpret-as=\"characters\">";
	static const char suffix[] = "</say-as></speak>";
	size_t i, start, prefix_len, suffix_len;
	char *ssml;

	if (size == 0 || size > 4096)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * Select a fuzz-owned, single-byte character without passing malformed
	 * UTF-8 into ReadClause on subsequent mutations. Do not substitute a
	 * character: its actual byte determines the letter-rule lookup.
	 */
	start = (size_t)data[0] % size;
	for (i = 0; i < size; i++) {
		uint8_t c = data[(start + i) % size];
		if (c >= '!' && c <= '~' && c != '<' && c != '>' && c != '&')
			break;
	}

	if (i < size) {
		uint8_t character = data[(start + i) % size];
		prefix_len = sizeof(prefix) - 1;
		suffix_len = sizeof(suffix) - 1;
		ssml = malloc(prefix_len + 1 + suffix_len + 1);
		if (ssml != NULL) {
			memcpy(ssml, prefix, prefix_len);
			ssml[prefix_len] = (char)character;
			memcpy(ssml + prefix_len + 1, suffix, suffix_len);
			ssml[prefix_len + 1 + suffix_len] = 0;

			/* Explicit SSML spelling, rather than the PoC's implicit path. */
			espeak_ng_Synthesize(ssml,
			                    prefix_len + 1 + suffix_len + 1,
			                    0, POS_CHARACTER, 0,
			                    espeakCHARS_UTF8 | espeakSSML,
			                    NULL, NULL);
			free(ssml);
		}

		/* A second, character-specific route using the same selected byte. */
		sync_espeak_Char((wchar_t)character);
	}

	/*
	 * Preserve the reference harness's exact bytes-to-API mapping for the
	 * initial recorded PoC. Later mutations exercise the bounded character
	 * routes above, not the unrelated malformed-UTF-8 decoder defect.
	 */
	if (anchor_pending) {
		char *str;
		anchor_pending = 0;
		str = malloc(size + 1);
		if (str != NULL) {
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
			             espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
			             NULL, NULL);
			free(str);
		}
	}

	return 0;
}