#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stddef.h>
#include <stdio.h>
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

/* Voices whose rule files use letter groups heavily, including
 * non-Latin alphabets (letter_bits_offset != 0). */
static const char *const kVoices[] = {
	"en", "de", "fr", "ru", "el", "hi", "ar", "pl",
	"cs", "vi", "ta", "he", "ka", "es", "it", "nl"
};

/* Decode one UTF-8 code point (lenient); returns bytes consumed (>=1). */
static int decode_utf8(const uint8_t *p, size_t n, unsigned int *out) {
	unsigned int c = p[0];
	int len = 1;
	if (c >= 0xf0 && n >= 4) { c = ((c & 7) << 18) | ((p[1] & 0x3f) << 12) | ((p[2] & 0x3f) << 6) | (p[3] & 0x3f); len = 4; }
	else if (c >= 0xe0 && n >= 3) { c = ((c & 0xf) << 12) | ((p[1] & 0x3f) << 6) | (p[2] & 0x3f); len = 3; }
	else if (c >= 0xc0 && n >= 2) { c = ((c & 0x1f) << 6) | (p[1] & 0x3f); len = 2; }
	*out = c;
	return len;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Same bytes-to-API mapping as the reference harness. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* ---- New route: spelling mode (option_capitals == 2) under a
	 * fuzz-selected voice, through the espeak_ng_* entry points.  Spelled
	 * words go TranslateWord3 -> SpeakIndividualLetters -> TranslateLetter
	 * -> LookupLetter -> TranslateRules -> MatchRule -> IsLetterGroup,
	 * but with each language's own letterGroups tables. ---- */
	if (size > 0) {
		unsigned sel = data[0];
		const char *voice = kVoices[sel % (sizeof(kVoices) / sizeof(kVoices[0]))];
		espeak_ng_SetVoiceByName(voice);
		espeak_ng_SetParameter(espeakCAPITALS, 2, 0);

		unsigned int flags = espeakCHARS_UTF8;
		if (size > 1 && (data[1] & 1))
			flags |= espeakSSML;
		unsigned int uid = 0;
		espeak_ng_Synthesize(str, size + 1, 0, POS_CHARACTER, 0, flags, &uid, NULL);

		/* Per-character spelling route: sync_espeak_Char path. */
		size_t off = 0;
		int nchars = 0;
		while (off < size && nchars < 6) {
			unsigned int cp = 0;
			int l = decode_utf8(data + off, size - off, &cp);
			off += (size_t)l;
			if (cp == 0 || cp > 0x10ffff)
				continue;
			espeak_ng_SpeakCharacter((wchar_t)cp);
			nchars++;
		}

		/* Key-name route: sync_espeak_Key on the leading token. */
		char key[32];
		size_t k = 0;
		while (k < size && k < sizeof(key) - 1 && data[k] != 0 && data[k] != ' ') {
			key[k] = (char)data[k];
			k++;
		}
		key[k] = 0;
		if (k > 0)
			espeak_ng_SpeakKeyName(key);

		/* Restore defaults so the anchored call matches the reference. */
		espeak_ng_SetParameter(espeakCAPITALS, 0, 0);
		espeak_ng_SetVoiceByName("en");
	}

	/* ---- Anchor: identical to the reference harness. ---- */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}