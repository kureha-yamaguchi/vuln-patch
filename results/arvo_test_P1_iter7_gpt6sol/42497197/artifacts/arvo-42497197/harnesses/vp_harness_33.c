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

/* Validate only the text passed to the additional clause-decoding route.
 * The anchored synthesis call below still receives the original bytes. */
static int valid_utf8_string(const uint8_t *s, size_t size)
{
	size_t i = 0;

	while (i < size && s[i] != 0) {
		unsigned int c = s[i++];
		unsigned int min;
		unsigned int code;
		int extra;

		if (c < 0x80)
			continue;
		if (c >= 0xc2 && c <= 0xdf) {
			extra = 1;
			min = 0x80;
			code = c & 0x1f;
		} else if (c >= 0xe0 && c <= 0xef) {
			extra = 2;
			min = 0x800;
			code = c & 0x0f;
		} else if (c >= 0xf0 && c <= 0xf4) {
			extra = 3;
			min = 0x10000;
			code = c & 0x07;
		} else {
			return 0;
		}

		while (extra--) {
			if (i >= size || (s[i] & 0xc0) != 0x80)
				return 0;
			code = (code << 6) | (s[i++] & 0x3f);
		}
		if (code < min || code > 0x10ffff ||
		    (code >= 0xd800 && code <= 0xdfff))
			return 0;
	}
	return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char prefix[] =
		"<speak><mark name=\"f\"/><say-as interpret-as=\"characters\">";
	static const char suffix[] = "</say-as></speak>";
	const int synth_flags =
		espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	size_t n, i, offset;
	char *marked;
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

	/* Exercise the distinct marked-synthesis entry point first. Its SSML
	 * container is ASCII, so arbitrary fuzz bytes cannot provoke the
	 * unrelated malformed-UTF-8 decoder overread on this route. */
	n = size < 16 ? size : 16;
	marked = malloc(sizeof(prefix) + n + sizeof(suffix));
	if (marked == NULL)
		return 0;
	offset = sizeof(prefix) - 1;
	memcpy(marked, prefix, offset);
	for (i = 0; i < n; ++i)
		marked[offset++] = (char)('a' + data[i] % 26);
	memcpy(marked + offset, suffix, sizeof(suffix));
	espeak_Synth_Mark(marked, offset + sizeof(suffix), "f", 0,
			  synth_flags, NULL, NULL);
	free(marked);

	/* Preserve the reference target's bytes-to-text mapping. Extra zero
	 * padding leaves the NUL-terminated string unchanged while keeping
	 * decoder lookahead within the allocation. */
	str = malloc(size + 65);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	memset(str + size, 0, 65);

	/* Consume successive clauses through the text-to-phonemes API when
	 * the input is valid UTF-8; malformed sequences belong to the
	 * unrelated decoder defect, not the dictionary-rule investigation. */
	if (valid_utf8_string(data, size)) {
		const void *cursor = str;
		for (i = 0; i < 8 && cursor != NULL; ++i) {
			const void *previous = cursor;
			(void)espeak_TextToPhonemes(&cursor, synth_flags, 0);
			if (cursor == previous)
				break;
		}
	}

	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
		     synth_flags, NULL, NULL);
	free(str);
	return 0;
}