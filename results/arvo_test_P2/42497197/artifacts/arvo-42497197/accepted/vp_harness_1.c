#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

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
	(void) argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Languages whose letter-group rules are interesting (the fix touched kk). */
static const char *langs[] = {
	"kk", "en", "ru", "tt", "ba", "ky", "az", "tr", "uz",
	"ht", "hak", "py", "quc", "ru-lv", "ug", "cv"
};

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* 1) Anchor: identical bytes-to-API mapping as the reference harness. */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	char *str = malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth((char *) str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	/* Exploration passes: limit input size to keep executions fast. */
	if (size > 0 && size <= 4096) {
		unsigned int sel = 0;
		for (size_t i = 0; i < size; i += 64)
			sel = sel * 31u + data[i];
		sel ^= (unsigned int) size;
		const char *lang = langs[sel % (sizeof(langs) / sizeof(langs[0]))];

		if (espeak_SetVoiceByName(lang) == EE_OK) {
			/* 2) Plain text synthesis (no SSML, no phoneme input) in chosen language. */
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth((char *) str, size + 1, 0, POS_CHARACTER, 0,
			             espeakCHARS_UTF8, NULL, NULL);

			/* 3) Text-to-phonemes route into TranslateClause. */
			memcpy(str, data, size);
			str[size] = 0;
			const void *tp = str;
			int guard = 0;
			int phmode = (sel & 0x100) ? 0x02 : 0;
			while (tp != NULL && guard++ < 256) {
				const char *ph = espeak_TextToPhonemes(&tp, espeakCHARS_UTF8, phmode);
				(void) ph;
			}

			/* 4) Key route: SAYAS_KEY spells single letters via TranslateLetter. */
			char key[33];
			size_t k = 0;
			while (k < size && k < 32 && data[k] != 0) {
				key[k] = (char) data[k];
				k++;
			}
			key[k] = 0;
			if (k > 0)
				espeak_Key(key);

			/* 5) SSML say-as characters: forces SpeakIndividualLetters path. */
			if (size <= 1024) {
				static const char pre[] = "<speak><say-as interpret-as=\"characters\">";
				static const char post[] = "</say-as></speak>";
				size_t tot = sizeof(pre) - 1 + size + sizeof(post) - 1 + 1;
				char *ss = malloc(tot);
				if (ss != NULL) {
					size_t o = 0;
					memcpy(ss + o, pre, sizeof(pre) - 1); o += sizeof(pre) - 1;
					for (size_t i = 0; i < size; i++) {
						char c = (char) data[i];
						if (c == 0 || c == '<' || c == '&')
							c = ' ';
						ss[o++] = c;
					}
					memcpy(ss + o, post, sizeof(post) - 1); o += sizeof(post) - 1;
					ss[o] = 0;
					espeak_Synth(ss, o + 1, 0, POS_CHARACTER, 0,
					             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
					free(ss);
				}
			}
		}
		/* Restore default voice so the anchor call sees a consistent state. */
		espeak_SetVoiceByName("en");
	}

	free(str);
	return 0;
}