#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Voices whose translator->encoding is an 8-bit codepage (not UTF-8),
 * so that with espeakCHARS_8BIT the codepage string decoder
 * (string_decoder_getc_codepage) is installed and its unchecked
 * *decoder->current++ look-ahead can over-read at end-of-input. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"zh",   /* big5 / gbk family */
	"ko",
	"el",   /* greek codepage */
	"en",   /* iso-8859-1 default */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve one control byte selecting the codepage voice, but keep the
	 * whole remaining buffer flowing to the API as the PoC does. We do NOT
	 * drop the control byte from the payload for the default case so the
	 * recorded 2-byte PoC still reaches the decoder look-ahead path. */
	unsigned sel = data[0] % (sizeof(codepage_voices) / sizeof(codepage_voices[0]));

	/* Select a non-UTF-8 voice so the 8-bit codepage decoder is used. */
	espeak_SetVoiceByName(codepage_voices[sel]);

	/* Keep the reference harness's byte->API mapping: NUL-terminated copy of
	 * the full fuzz bytes, length size+1, no re-encoding, no prefix stripped. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* espeakCHARS_8BIT: route through the codepage string decoder.
	 * espeakSSML: enable the '<' / '&' look-ahead scanners in ReadClause
	 * so GetC() is called again at/after the last byte -> codepage over-read. */
	int synth_flags = espeakCHARS_8BIT | espeakSSML;

	espeak_Synth((char *) str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}