#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* Declaration from the project's synthesis implementation. */
extern espeak_ng_STATUS sync_espeak_Synth_Mark(
	unsigned int unique_identifier, const void *text, const char *index_mark,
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

static void ConsumeClauses(const char *text, size_t length, int textmode)
{
	const void *cursor = text;
	uintptr_t begin = (uintptr_t)text;
	uintptr_t end = begin + length;

	for (int i = 0; i < 4; i++) {
		uintptr_t before = (uintptr_t)cursor;
		if (before < begin || before >= end || *(const char *)cursor == '\0')
			break;

		(void)espeak_TextToPhonemes(&cursor, textmode, 0);

		uintptr_t after = (uintptr_t)cursor;
		if (after <= before || after < begin || after >= end ||
		    *(const char *)cursor == '\0')
			break;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char prefix[] =
		"<speak><mark name=\"variant\"/>"
		"<say-as interpret-as=\"characters\">";
	static const char suffix[] = "</say-as></speak>";
	static const char hex[] = "0123456789ABCDEF";
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	if (size == 0 || size > 8192)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * Exercise the marked-synthesis entry point before the anchored call.
	 * Keep this separate SSML input ASCII-only so malformed UTF-8 cannot
	 * divert the variant into the clause decoder.
	 */
	size_t offset = (size_t)data[0] % size;
	size_t count = size - offset;
	if (count > 96)
		count = 96;

	size_t capacity = sizeof(prefix) + 2 * count + sizeof(suffix);
	char *variant = malloc(capacity);
	if (variant == NULL)
		return 0;

	size_t used = sizeof(prefix) - 1;
	memcpy(variant, prefix, used);
	for (size_t i = 0; i < count; i++) {
		uint8_t c = data[offset + i];
		if (c >= 0x20 && c <= 0x7e &&
		    c != '&' && c != '<' && c != '>') {
			variant[used++] = (char)c;
		} else {
			variant[used++] = hex[c >> 4];
			variant[used++] = hex[c & 15];
		}
	}
	memcpy(variant + used, suffix, sizeof(suffix));
	used += sizeof(suffix) - 1;

	(void)sync_espeak_Synth_Mark(0, variant, "variant", 0, flags, NULL);
	ConsumeClauses(variant, used, flags);
	free(variant);

	/* Preserve the reference harness's exact bytes-to-synthesis mapping. */
	char *str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = '\0';

	/*
	 * For ordinary ASCII mutations, also translate the unchanged input
	 * through the text-to-phonemes clause path. Avoid feeding malformed
	 * UTF-8 to that path's unrelated clause decoder.
	 */
	if (size <= 1536) {
		size_t i;
		for (i = 0; i < size; i++) {
			if (data[i] == 0 || data[i] >= 0x80)
				break;
		}
		if (i == size)
			ConsumeClauses(str, size, flags);
	}

	(void)espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
	                   flags, NULL, NULL);
	free(str);
	return 0;
}