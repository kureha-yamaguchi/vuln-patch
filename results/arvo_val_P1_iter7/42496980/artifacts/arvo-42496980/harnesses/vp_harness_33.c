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
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	setenv("ESPEAK_DATA_PATH", filepath, 0);
	return 0;
}

/* Voices whose translator->encoding is an 8-bit codepage rather than UTF-8.
 * Selecting one of these makes text_decoder_decode_string_multibyte install the
 * codepage ->get (string_decoder_getc_codepage) under espeakCHARS_8BIT, so the
 * ReadClause/GetC look-ahead past end hits that decoder instead of the UTF-8 one. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"bg",   /* ISO-8859-5 family */
	"el",   /* ISO-8859-7 */
	"pl",   /* ISO-8859-2 */
	"tr",   /* ISO-8859-9 */
	"en",   /* fallback / ISO-8859-1 default */
};
#define N_CODEPAGE_VOICES (sizeof(codepage_voices)/sizeof(codepage_voices[0]))

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Carve one control byte to pick the codepage voice, but still feed the
	 * whole fuzz buffer (including that byte) to the API, so the PoC bytes
	 * "<w" reach GetC/ReadClause exactly as the reference harness delivers them.
	 * We do NOT consume a prefix out of the payload: the voice index is derived
	 * from the first byte but the first byte stays in the string. */
	unsigned voice_ix = 0;
	if (size > 0)
		voice_ix = data[0] % N_CODEPAGE_VOICES;

	/* Select a codepage voice so translator->encoding != UTF-8. This is the
	 * route-defining state for H3: the installed decoder ->get becomes the
	 * 8-bit codepage decoder when espeakCHARS_8BIT is used below. */
	espeak_ng_STATUS vstat = espeak_ng_SetVoiceByName(codepage_voices[voice_ix]);
	if (vstat != ENS_OK) {
		/* fall back so we still have a translator installed */
		espeak_ng_SetVoiceByName("en");
	}

	/* NUL-terminated copy of the fuzz data, same mapping as the reference
	 * harness (no length prefix, no re-encoding). */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* ---- NEW ROUTE: espeak_TextToPhonemes ----
	 * This installs its own decoder over the caller's string and calls
	 * ReadClause repeatedly, with end-of-text state driven by the textptr
	 * update rather than Synthesize's loop. Combined with the codepage voice
	 * encoding and espeakCHARS_8BIT, GetC's look-ahead past the end of the
	 * short buffer hits string_decoder_getc_codepage. Drive this BEFORE the
	 * anchored call so on a fixed build the fuzzer explores this route.
	 *
	 * Keep phonememode small (0) to minimise the amount of downstream
	 * dictionary/letter work and avoid steering content into the unrelated
	 * SpeakIndividualLetters/LookupDict2 single_letter path. */
	{
		const void *textptr = (const void *)str;
		int textmode = espeakCHARS_8BIT | espeakSSML;
		/* espeak_TextToPhonemes consumes the string, advancing textptr; stop
		 * when it returns NULL or the pointer stops advancing to keep per-input
		 * work bounded. */
		int guard = 0;
		while (textptr != NULL && *((const char *)textptr) != 0 && guard < 64) {
			const void *before = textptr;
			espeak_TextToPhonemes(&textptr, textmode, 0);
			if (textptr == before)
				break;
			guard++;
		}
	}

	/* ---- ANCHOR: espeak_Synth ----
	 * Same byte-to-API mapping as the reference harness (buffer + size+1),
	 * but with espeakCHARS_8BIT so the codepage decoder ->get is selected for
	 * the codepage voice. This reproduces the ReadClause/GetC look-ahead past
	 * the end of the copied input buffer through the 8-bit codepage decoder
	 * (H3), a different decoder ->get than the UTF-8 path of the PoC. */
	int synth_flags = espeakCHARS_8BIT | espeakPHONEMES | espeakSSML;
	espeak_Synth((char *) str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}