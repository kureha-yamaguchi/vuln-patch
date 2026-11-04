#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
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
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/*
 * ROUTE: espeak_TextToPhonemes() -> TranslateClause() -> ReadClause()
 *        -> GetC() -> text_decoder_getc() -> string_decoder_getc_utf_8()
 *
 * This is a DIFFERENT public entry point than espeak_Synth(). It drives
 * the exact same clause-reading / UTF-8 decoding region (the crash site)
 * but reaches TranslateClause via the espeak_TextToPhonemes caller, which
 * no accepted harness has used to enter ReadClause. The same malformed /
 * truncated multibyte tail bytes that overrun the decoder buffer are
 * exercised here along an untried call path.
 *
 * We keep the reference harness's bytes-to-API mapping for the main input:
 * copy (data,size) into a NUL-terminated buffer and hand it to the API the
 * same way, so the recorded PoC remains a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	int textmode = espeakCHARS_UTF8;
	int phonememode = 0;

	/* Drive the SAME input through espeak_TextToPhonemes, a different public
	 * entry point into TranslateClause -> ReadClause -> GetC -> the UTF-8
	 * decoder region. Loop until the whole text is consumed so the decoder
	 * walks every byte, including trailing truncated multibyte sequences. */
	const void *textptr = (const void *)str;
	int guard = 0;
	while (textptr != NULL && *(const char *)textptr != 0 && guard < 10000) {
		const char *phon = espeak_TextToPhonemes(&textptr, textmode, phonememode);
		(void)phon;
		guard++;
	}

	/* Also exercise the espeak_Synth route (SSML enabled) on the same bytes,
	 * so both clause-reading entry points see this input. */
	{
		int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
		char *str2 = malloc(size + 1);
		if (str2) {
			memcpy(str2, data, size);
			str2[size] = 0;
			espeak_Synth((char *)str2, size + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			free(str2);
		}
	}

	free(str);
	return 0;
}