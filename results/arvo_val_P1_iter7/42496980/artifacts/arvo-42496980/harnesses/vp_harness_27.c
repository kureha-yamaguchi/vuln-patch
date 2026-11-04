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

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Codepage / non-UTF-8 voices: selecting one installs the 8-bit codepage
 * decoder (string_decoder_getc_codepage) over the input buffer via
 * translator->encoding, which performs the same unchecked *current++ read
 * as the UTF-8 decoder named in the crash. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"cs",   /* ISO-8859-2 family */
	"el",   /* ISO-8859-7 */
	"pl",
	"hu",
	"tr",
	"bg",
	"sk",
};
#define N_CP_VOICES (int)(sizeof(codepage_voices)/sizeof(codepage_voices[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the controlling field: first byte selects which codepage voice
	 * (hence which 8-bit decoder ->get) is installed. Give the fuzzer the
	 * whole range; the remaining bytes are the text payload. */
	int vsel = data[0] % N_CP_VOICES;
	const char *voice = codepage_voices[vsel];

	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Select the codepage voice so translator->encoding is a non-UTF-8
	 * 8-bit codepage -> string_decoder_getc_codepage becomes the decoder. */
	if (espeak_SetVoiceByName(voice) != EE_OK) {
		/* fall back to default so the PoC still exercises a decoder path */
		espeak_SetVoiceByName("en");
	}

	/* Reference byte-to-API mapping: NUL-terminated copy, length size+1. */
	char *str = malloc(plen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, plen);
	str[plen] = 0;

	/* espeakCHARS_8BIT selects the codepage decoder branch; espeakSSML
	 * enables the '<' tag scanner and '&' entity scanner whose unchecked
	 * trailing GetC() look-ahead drives the decoder one byte past end.
	 * No espeakPHONEMES here, to steer away from the phoneme dictionary
	 * stage whose LookupDict2/single_letter crashes are unrelated. */
	int synth_flags = espeakCHARS_8BIT | espeakSSML;

	espeak_Synth((char *) str, plen + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}