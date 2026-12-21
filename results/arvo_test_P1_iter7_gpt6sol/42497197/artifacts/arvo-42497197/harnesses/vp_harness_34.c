#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/* Signature from src/libespeak-ng/speech.c. */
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
	static const char prefix[] =
		"<speak><mark name=\"probe\"/>"
		"<say-as interpret-as=\"characters\">";
	static const char suffix[] = "</say-as></speak>";
	static const char letters[] = "abcdefghijklmnopqrstuvwxyz0123456789";
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	char *text, *phoneme_text, *marked;
	size_t n, i, pos, text_length;
	const void *cursor;
	volatile unsigned char consumed = 0;

	if (size > 65536)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the reference harness's bytes-to-synthesis mapping intact. */
	text = malloc(size + 1);
	phoneme_text = calloc(size + 65, 1);
	n = size < 48 ? size : 48;
	marked = malloc(sizeof(prefix) + n + n / 3 + sizeof(suffix));
	if (text == NULL || phoneme_text == NULL || marked == NULL) {
		free(text);
		free(phoneme_text);
		free(marked);
		return 0;
	}
	memcpy(text, data, size);
	text[size] = 0;
	memcpy(phoneme_text, data, size);

	/* Exercise the distinct marked-synthesis route before the PoC anchor.
	 * Its SSML payload is ASCII so malformed UTF-8 cannot obscure rule
	 * matching with a decoder failure. */
	memcpy(marked, prefix, sizeof(prefix) - 1);
	pos = sizeof(prefix) - 1;
	for (i = 0; i < n; i++) {
		if (i != 0 && i % 3 == 0)
			marked[pos++] = ' ';
		marked[pos++] = letters[data[i] % (sizeof(letters) - 1)];
	}
	memcpy(marked + pos, suffix, sizeof(suffix));
	sync_espeak_Synth_Mark(0, marked, "probe", 0, flags, NULL);

	/* Translate successive clauses of the unchanged input. Never call the
	 * decoder again at, or beyond, the first NUL terminator. */
	text_length = strlen(phoneme_text);
	cursor = phoneme_text;
	for (i = 0; i < 8; i++) {
		uintptr_t current = (uintptr_t)cursor;
		uintptr_t begin = (uintptr_t)phoneme_text;
		const void *previous;
		const char *result;

		if (current < begin || current - begin >= text_length)
			break;
		previous = cursor;
		result = espeak_TextToPhonemes(&cursor, flags, 0);
		if (result != NULL && result[0] != 0)
			consumed ^= (unsigned char)result[0];
		if (cursor == NULL || (uintptr_t)cursor <= (uintptr_t)previous)
			break;
	}
	(void)consumed;

	espeak_Synth(text, size + 1, 0, POS_CHARACTER, 0,
		     flags, NULL, NULL);

	free(marked);
	free(phoneme_text);
	free(text);
	return 0;
}