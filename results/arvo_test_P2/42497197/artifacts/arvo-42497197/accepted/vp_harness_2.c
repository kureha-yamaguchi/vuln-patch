#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stdio.h>
#include <stddef.h>
#include <wchar.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Minimal UTF-8 decoder used only to pick code points for espeak_Char. */
static size_t decode_utf8(const uint8_t *s, size_t n, unsigned int *out)
{
	uint8_t c = s[0];
	if (c < 0x80) { *out = c; return 1; }
	if ((c & 0xe0) == 0xc0 && n >= 2) {
		*out = ((c & 0x1f) << 6) | (s[1] & 0x3f);
		return 2;
	}
	if ((c & 0xf0) == 0xe0 && n >= 3) {
		*out = ((c & 0x0f) << 12) | ((s[1] & 0x3f) << 6) | (s[2] & 0x3f);
		return 3;
	}
	if ((c & 0xf8) == 0xf0 && n >= 4) {
		*out = ((c & 0x07) << 18) | ((s[1] & 0x3f) << 12) |
		       ((s[2] & 0x3f) << 6) | (s[3] & 0x3f);
		return 4;
	}
	*out = c;
	return 1;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	char *str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* New route 1: espeak_Synth_Mark -> sync_espeak_Synth_Mark -> Synthesize.
	 * Same bytes, same flags (SSML is forced by Synth_Mark), no index mark so
	 * nothing is skipped. */
	espeak_Synth_Mark((char *)str, size + 1, NULL, 0,
	                  espeakCHARS_UTF8 | espeakPHONEMES, NULL, NULL);

	/* New route 2: espeak_Char -> sync_espeak_Char, which wraps the character
	 * in <say-as interpret-as="tts:char"> and goes down the
	 * SpeakIndividualLetters / TranslateLetter / LookupLetter path directly.
	 * Vary the capitals option so TranslateLetter's 'capital' branches run. */
	espeak_SetParameter(espeakCAPITALS, (int)(size % 4), 0);
	{
		size_t off = 0;
		int count = 0;
		while (off < size && count < 16) {
			unsigned int cp = 0;
			size_t n = decode_utf8(data + off, size - off, &cp);
			off += n;
			if (cp == 0 || cp > 0x10ffff)
				continue;
			espeak_Char((wchar_t)cp);
			count++;
		}
	}
	espeak_SetParameter(espeakCAPITALS, 0, 0);

	/* Anchor: the reference harness mapping. */
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}