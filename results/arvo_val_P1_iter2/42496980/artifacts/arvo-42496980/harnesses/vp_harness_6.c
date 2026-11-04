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

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the reference harness's bytes->API mapping: NUL-terminated
	 * copy of the raw input, same UTF8/SSML/PHONEMES flag set, so the
	 * recorded 2-byte PoC ("<w") stays a valid seed. We diverge by
	 * driving the same text through espeak_TextToPhonemes — a public
	 * entry point that reaches TranslateClause -> ReadClause -> GetC ->
	 * text_decoder_getc -> string_decoder_getc_utf_8 along a route no
	 * accepted harness has exercised. The faulting multibyte-tail
	 * decode logic is identical, but the decoder setup and clause loop
	 * are driven differently here, so the end-bound assumption is
	 * probed from a fresh angle. */

	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	int textmode = espeakCHARS_UTF8;
	int phonememode = 0; /* plain IPA-ish ascii phoneme string */

	/* espeak_TextToPhonemes consumes the text buffer clause-by-clause,
	 * advancing *textptr. Loop until the pointer is exhausted so that
	 * trailing (possibly truncated) multibyte sequences near the buffer
	 * end are fed into the decoder getc path. */
	const void *textptr = (const void *)str;
	int guard = 0;
	while (textptr != NULL && *((const char *)textptr) != 0 && guard < 64) {
		const char *phon = espeak_TextToPhonemes(&textptr, textmode, phonememode);
		(void)phon;
		guard++;
	}

	/* Also drive the same bytes through the normal synth path (the
	 * anchored route) so the PoC still reproduces the known crash on
	 * the vulnerable build, and so the fixed build keeps exploring. */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}