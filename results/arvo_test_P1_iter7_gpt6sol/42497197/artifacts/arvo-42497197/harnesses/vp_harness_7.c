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
	if (argv != NULL && *argv != NULL && (*argv)[0] != NULL)
		filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char prefix[] =
		"<say-as interpret-as=\"characters\">\xc2\xb2";
	static const char suffix[] = " </say-as>";
	char variant[128];
	char plain[64];
	size_t start, span, n;
	char *raw;

	if (size > 4096)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) <= 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		if (espeak_ng_SetVoiceByName("en") != ENS_OK)
			return 0;
		initialized = 1;
	}

	/*
	 * Keep the additional route valid UTF-8: select an unchanged,
	 * contiguous ASCII word from the fuzz input. Its first byte follows
	 * the superscript in the same spelled word, controlling the byte
	 * passed to LookupLetter before the explicit word boundary.
	 */
	for (start = 0; start < size; start++) {
		uint8_t c = data[start];
		if ((c >= '0' && c <= '9') ||
		    (c >= 'A' && c <= 'Z') ||
		    (c >= 'a' && c <= 'z'))
			break;
	}

	if (start < size) {
		for (span = 0; span < 24 && start + span < size; span++) {
			uint8_t c = data[start + span];
			if (!((c >= '0' && c <= '9') ||
			      (c >= 'A' && c <= 'Z') ||
			      (c >= 'a' && c <= 'z')))
				break;
		}

		n = sizeof(prefix) - 1;
		memcpy(variant, prefix, n);
		memcpy(variant + n, data + start, span);
		n += span;
		memcpy(variant + n, suffix, sizeof(suffix));

		/* Synthesis establishes text state before the separate
		 * text-to-phonemes entry point is used. */
		if (espeak_ng_Synthesize(
			    variant, n + sizeof(suffix), 0, POS_CHARACTER, 0,
			    espeakCHARS_UTF8 | espeakSSML, NULL, NULL) == ENS_OK) {
			const void *cursor;

			plain[0] = (char)0xc2;
			plain[1] = (char)0xb2;
			memcpy(plain + 2, data + start, span);
			plain[span + 2] = ' ';
			plain[span + 3] = '\0';
			cursor = plain;
			(void)espeak_TextToPhonemes(
				&cursor, espeakCHARS_UTF8, 0);
		}
	}

	/* Preserve the reference target's raw PoC-to-API mapping. */
	raw = malloc(size + 1);
	if (raw == NULL)
		return 0;
	memcpy(raw, data, size);
	raw[size] = '\0';
	espeak_Synth(raw, size + 1, 0, POS_CHARACTER, 0,
		     espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
		     NULL, NULL);
	free(raw);
	return 0;
}