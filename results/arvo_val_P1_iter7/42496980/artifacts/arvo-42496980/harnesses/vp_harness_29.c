#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <stdio.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Voices whose translator->encoding is an 8-bit codepage (ISO-8859-x / KOI8-R),
 * so that with espeakCHARS_8BIT the codepage string decoder ->get is installed,
 * driving string_decoder_getc_codepage on end-of-buffer look-ahead. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"el",   /* ISO-8859-7 */
	"pl",   /* ISO-8859-2 */
	"cs",   /* ISO-8859-2 */
	"tr",   /* ISO-8859-9 */
	"hu",   /* ISO-8859-2 */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the voice selector from the first byte, and give libFuzzer the
	 * whole range of it: it chooses which codepage decoder ->get is installed. */
	size_t nvoices = sizeof(codepage_voices) / sizeof(codepage_voices[0]);
	unsigned sel = data[0] % nvoices;

	/* Install a non-UTF-8 (8-bit codepage) voice. This is the NEW ROUTE:
	 * espeak_SetVoiceByName is not called by any accepted harness, and it
	 * changes translator->encoding so string_decoder_getc_codepage is used. */
	if (espeak_SetVoiceByName(codepage_voices[sel]) != EE_OK) {
		/* fall back to a known default codepage voice; if that also fails,
		 * just proceed with whatever voice is current. */
		espeak_SetVoiceByName("en");
	}

	/* The payload is the remaining bytes. Keep the reference harness's
	 * byte-to-API mapping: NUL-terminated copy, passed with length size+1,
	 * same flags-family (SSML enabled so the tag/entity look-ahead scanners
	 * run and drive GetC past end-of-buffer). We switch the character
	 * decoder to espeakCHARS_8BIT so the codepage ->get is installed. */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	char *str = malloc(plen + 1);
	if (!str)
		return 0;
	if (plen)
		memcpy(str, payload, plen);
	str[plen] = 0;

	/* Flags: 8-bit codepage decoder + SSML + phonemes, matching the reference
	 * harness's enabling of the tag/entity scanners that do unchecked
	 * GetC() look-ahead at end of the clause buffer. */
	int synth_flags = espeakCHARS_8BIT | espeakPHONEMES | espeakSSML;

	espeak_Synth((char *) str, plen + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);

	return 0;
}