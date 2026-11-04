#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3 harness: string_decoder_getc_codepage.
 *
 * Root cause under test: the string decoders in encoding.c dereference
 * decoder->current without first checking current < end, relying on callers
 * to have checked Eof().  ReadClause's SSML/entity/look-ahead paths call
 * GetC() again right at the clause boundary, driving the decoder one byte
 * past the copied input buffer.
 *
 * This harness opens a NEW ROUTE into that region: instead of the UTF-8
 * decoder (the PoC's path) it selects an 8-bit codepage voice and drives
 * synthesis with espeakCHARS_8BIT, so the codepage branch of the string
 * decoders is exercised.  It also uses a public entry point not called by
 * the accepted set -- espeak_TextToPhonemes -- which installs its own
 * decoder over the caller's string and runs ReadClause via a different
 * driver (TranslateClause invoked directly, not through Synthesize).
 *
 * To avoid re-finding the unrelated LookupDict2 / single_letter /
 * TranslateRules stack-buffer-overflows in the dictionary letter-translation
 * stage, we keep the payload extremely short and bias it toward SSML/entity
 * trigger bytes ('<', '&', '>', ';') so execution stays in the ReadClause
 * look-ahead / decoder region and does not reach word/letter dictionary
 * lookup with long alphabetic runs.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);

extern int LLVMFuzzerInitialize(const int* argc, char*** argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* 8-bit codepage voices: these have translator->encoding != UTF-8, so the
 * codepage branch of the string decoders is installed under espeakCHARS_8BIT. */
static const char *codepage_voices[] = {
	"ru",       /* KOI8-R */
	"bg",       /* Cyrillic */
	"el",       /* Greek ISO-8859-7 */
	"pl",       /* ISO-8859-2 */
	"cs",
	"en",       /* default ISO-8859-1 fallback */
};
#define N_VOICES (int)(sizeof(codepage_voices)/sizeof(codepage_voices[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath ? filepath : ".", 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the controlling field: first byte selects the codepage voice.
	 * Give the fuzzer the whole range; map it into the table. */
	int voice_idx = data[0] % N_VOICES;
	const char *voice = codepage_voices[voice_idx];

	/* Payload is the remainder of the fuzz data (same bytes-to-API mapping as
	 * the reference harness: raw bytes, NUL-terminated, length = n+1). */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Keep payload short so we stay in the ReadClause/decoder look-ahead region
	 * and do not drive long alphabetic words into the dictionary letter-lookup
	 * stage (the unrelated LookupDict2/single_letter crash family). */
	if (plen > 24)
		plen = 24;

	/* Select the 8-bit codepage voice: this installs the codepage ->get on the
	 * decoder, exercising string_decoder_getc_codepage rather than the UTF-8
	 * path used by the recorded PoC. */
	if (espeak_SetVoiceByName(voice) != EE_OK)
		espeak_SetVoiceByName("en");

	char *str = malloc(plen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, plen);
	str[plen] = 0;

	/* Flags: espeakCHARS_8BIT selects the codepage decoder for the voice's
	 * encoding; espeakSSML enables the '<' tag and '&' entity look-ahead
	 * scanners in ReadClause that call GetC() past the clause boundary.
	 * Do NOT include espeakPHONEMES here so the phoneme-input path differs
	 * from the accepted set. */
	unsigned int flags = espeakCHARS_8BIT | espeakSSML;

	/* NEW ROUTE: espeak_TextToPhonemes installs its own decoder over the
	 * caller's string and drives ReadClause through TranslateClause directly,
	 * reaching the codepage decoder look-ahead on a path no accepted harness
	 * takes. textmode carries the espeakCHARS_8BIT selection. */
	const void *tp = str;
	espeak_TextToPhonemes(&tp, flags, espeakPHONEMES_IPA);

	/* Then the primary synthesis route through the public API, keeping the
	 * reference harness's bytes-to-API mapping (buffer, size+1). This drives
	 * the same codepage-decoded bytes through Synthesize/SpeakNextClause/
	 * ReadClause/GetC into the string decoder, exercising the unchecked
	 * current<end read in the codepage branch. */
	espeak_Synth((char *) str, plen + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(str);
	return 0;
}