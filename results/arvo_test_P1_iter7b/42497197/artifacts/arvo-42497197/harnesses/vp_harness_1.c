#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stddef.h>
#include <stdio.h>

/*
 * Harness H2: drive TranslateRules via the per-letter spelling path
 * (SpeakIndividualLetters -> TranslateLetter -> LookupLetter -> TranslateRules
 *  -> MatchRule -> IsLetterGroup).
 *
 * 1) Anchor: the raw fuzz bytes go to espeak_Synth exactly as the reference
 *    harness does, so the recorded PoC stays a valid seed.
 * 2) Explore: the same bytes are wrapped in an SSML <say-as> container, which
 *    forces option_sayas into a character-spelling mode. Every letter is then
 *    spelled out individually.
 * 3) Also explored: espeak_Char / espeak_Key (the single-char and key
 *    entries), and espeak_TextToPhonemes (TranslateClause without audio).
 */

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
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

#define MAX_SECONDARY 384

static const char *const sayas_modes[] = {
	"characters",
	"tts:char",
	"tts:key",
	"characters",
};

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* ---- 1) anchor: identical bytes-to-API mapping as the reference ---- */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	char *str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth((char *) str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	if (size == 0) {
		free(str);
		return 0;
	}

	/* selector derived from the input (does not alter the anchor bytes) */
	uint8_t sel = data[size - 1];
	size_t plen = size < MAX_SECONDARY ? size : MAX_SECONDARY;

	/* ---- 2) say-as container: force individual-letter spelling ---- */
	{
		const char *mode = sayas_modes[sel & 3];
		static const char pre1[] = "<speak><say-as interpret-as=\"";
		static const char pre2[] = "\">";
		static const char post[] = "</say-as></speak>";
		size_t cap = sizeof(pre1) + strlen(mode) + sizeof(pre2) + plen + sizeof(post) + 1;
		char *ssml = malloc(cap);
		if (ssml != NULL) {
			size_t off = 0;
			memcpy(ssml + off, pre1, sizeof(pre1) - 1); off += sizeof(pre1) - 1;
			memcpy(ssml + off, mode, strlen(mode));     off += strlen(mode);
			memcpy(ssml + off, pre2, sizeof(pre2) - 1); off += sizeof(pre2) - 1;
			/* raw payload bytes; embedded NULs simply truncate the text */
			memcpy(ssml + off, data, plen);             off += plen;
			memcpy(ssml + off, post, sizeof(post) - 1); off += sizeof(post) - 1;
			ssml[off] = 0;

			/* vary capitals handling (affects spell_word / capital lookup) */
			espeak_SetParameter(espeakCAPITALS, (sel >> 2) & 3, 0);
			espeak_Synth(ssml, off + 1, 0, POS_CHARACTER, 0,
			             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
			espeak_SetParameter(espeakCAPITALS, 0, 0);
			free(ssml);
		}
	}

	/* ---- 3a) espeak_Char with a codepoint carved from the input ---- */
	if (size >= 2) {
		unsigned int cp = (unsigned int)data[0] | ((unsigned int)data[1] << 8);
		if (size >= 3 && (sel & 0x10))
			cp |= ((unsigned int)(data[2] & 0x1f)) << 16;
		if (cp != 0 && cp <= 0x10ffff)
			espeak_Char((wchar_t) cp);
	}

	/* ---- 3b) espeak_Key with a short key name (SAYAS_KEY path) ---- */
	{
		size_t klen = size < 32 ? size : 32;
		char key[33];
		memcpy(key, data, klen);
		key[klen] = 0;
		if (key[0] != 0)
			espeak_Key(key);
	}

	/* ---- 3c) TextToPhonemes: TranslateClause without audio ---- */
	if (sel & 0x20) {
		char *txt = malloc(plen + 1);
		if (txt != NULL) {
			memcpy(txt, data, plen);
			txt[plen] = 0;
			const void *tp = txt;
			int iter = 0;
			while (tp != NULL && iter < 64) {
				espeak_TextToPhonemes(&tp, espeakCHARS_UTF8, 0);
				iter++;
			}
			free(txt);
		}
	}

	free(str);
	return 0;
}