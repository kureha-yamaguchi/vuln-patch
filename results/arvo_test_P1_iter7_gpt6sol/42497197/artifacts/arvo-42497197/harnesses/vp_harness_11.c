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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char prefix[] =
		"<speak><say-as interpret-as=\"characters\">";
	static const char suffix[] = "</say-as></speak>";
	static const char hex[] = "0123456789ABCDEF";
	const int anchor_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	size_t n, i;
	char *ssml, *p, *original;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size == 0 || size > 4096)
		return 0;

	/* A separate public character-spelling entry point, before the
	 * anchored call can reproduce its known crash. */
	espeak_Char((wchar_t)data[0]);

	/* Keep the SSML decoder's input ASCII while allowing every payload
	 * byte to select the character presented to character spelling. */
	n = size < 96 ? size : 96;
	ssml = malloc(sizeof(prefix) + 6 * n + sizeof(suffix));
	if (ssml != NULL) {
		p = ssml;
		memcpy(p, prefix, sizeof(prefix) - 1);
		p += sizeof(prefix) - 1;

		for (i = 0; i < n; ++i) {
			unsigned char c = data[i];

			if (c >= 0x20 && c <= 0x7e &&
			    c != '&' && c != '<' && c != '>') {
				*p++ = (char)c;
			} else if (c < 0x20) {
				/* XML cannot contain these code points. Preserve
				 * their distinct byte values as two hex characters. */
				*p++ = hex[c >> 4];
				*p++ = hex[c & 15];
			} else {
				*p++ = '&';
				*p++ = '#';
				*p++ = 'x';
				*p++ = hex[c >> 4];
				*p++ = hex[c & 15];
				*p++ = ';';
			}
		}

		memcpy(p, suffix, sizeof(suffix));
		p += sizeof(suffix) - 1;
		espeak_ng_Synthesize(ssml, (size_t)(p - ssml) + 1,
				    0, POS_CHARACTER, 0,
				    espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
		free(ssml);
	}

	/* Preserve the reference harness's bytes-to-API mapping for the PoC. */
	original = malloc(size + 1);
	if (original != NULL) {
		memcpy(original, data, size);
		original[size] = 0;
		espeak_Synth(original, size + 1, 0, POS_CHARACTER, 0,
			     anchor_flags, NULL, NULL);
		free(original);
	}

	return 0;
}