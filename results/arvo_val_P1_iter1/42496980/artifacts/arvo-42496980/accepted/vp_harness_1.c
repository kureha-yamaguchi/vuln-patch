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

static uint32_t mix(const uint8_t *data, size_t size) {
	uint32_t h = 2166136261u;
	for (size_t i = 0; i < size; i++) {
		h ^= data[i];
		h *= 16777619u;
	}
	return h;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* 1) Anchor: exactly the reference mapping (tight heap buffer, NUL-terminated). */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);
	free(str);

	uint32_t h = mix(data, size);

	/* 2) Same bytes, different reader-state paths into ReadClause/GetC:
	 *    skip positions / end positions make ReadClause UngetC and re-read at the boundary. */
	str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	{
		unsigned int pos = size ? (h % (unsigned int)(size + 1)) : 0;
		unsigned int endpos = size ? ((h >> 8) % (unsigned int)(size + 2)) : 0;
		espeak_POSITION_TYPE pt = (espeak_POSITION_TYPE)(1 + ((h >> 16) % 3));
		espeak_Synth(str, size + 1, pos, pt, endpos, synth_flags, NULL, NULL);
	}
	free(str);

	/* 3) Non-SSML / non-phoneme modes and other encodings over the same byte string. */
	str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	{
		static const int alt_flags[] = {
			espeakCHARS_UTF8,
			espeakCHARS_UTF8 | espeakSSML,
			espeakCHARS_AUTO | espeakSSML,
			espeakCHARS_8BIT | espeakSSML | espeakPHONEMES,
		};
		int f = alt_flags[(h >> 4) % (sizeof(alt_flags) / sizeof(alt_flags[0]))];
		espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0, f, NULL, NULL);
	}
	free(str);

	/* 4) Synth_Mark route-in (Synthesize via sync_espeak_Synth_Mark). */
	str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth_Mark(str, size + 1, "m", 0, synth_flags, NULL, NULL);
	free(str);

	/* 5) TextToPhonemes route-in: TranslateClause directly, repeated until consumed. */
	str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	{
		const void *p = str;
		int iter = 0;
		while (p != NULL && iter < 64) {
			const char *ph = espeak_TextToPhonemes(&p, espeakCHARS_UTF8, (int)((h >> 12) & 0x3));
			(void)ph;
			iter++;
		}
	}
	free(str);

	/* 6) Wide-char decoder over the same content (exact-sized buffer). */
	{
		wchar_t *w = malloc((size + 1) * sizeof(wchar_t));
		if (!w)
			return 0;
		for (size_t i = 0; i < size; i++)
			w[i] = (wchar_t)data[i];
		w[size] = 0;
		espeak_Synth(w, (size + 1) * sizeof(wchar_t), 0, POS_CHARACTER, 0,
		             espeakCHARS_WCHAR | espeakSSML, NULL, NULL);
		free(w);
	}

	return 0;
}