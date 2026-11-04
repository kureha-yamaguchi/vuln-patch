#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3: string_decoder_getc_codepage
 *
 * Root cause under analysis: the string decoders in encoding.c dereference
 * decoder->current without first checking current < end, relying on callers
 * (ReadClause/GetC look-ahead) to have checked Eof() first. The PoC hit the
 * UTF-8 decoder; this harness drives the SAME unchecked-read assumption through
 * the 8-bit codepage decoder (string_decoder_getc_codepage), selected by
 * espeakCHARS_8BIT together with a voice whose translator->encoding is an
 * 8-bit codepage (e.g. Russian KOI8-R / ISO-8859-x fallback).
 *
 * New route into the region vs. earlier harnesses:
 *   - uses espeak_SetVoiceByName (public API not called by accepted harnesses)
 *   - uses espeakCHARS_8BIT (codepage decoder path), not espeakCHARS_UTF8
 *
 * We deliberately steer AWAY from the unrelated LookupDict2/single_letter
 * stack/global over-reads in the dictionary letter-translation stage: those
 * are triggered by isolated single-letter / letter-spelling words. To avoid
 * driving that stage we keep the clause content biased toward SSML tag/entity
 * look-ahead bytes ('<', '&', '>') and punctuation rather than bare letters,
 * so the decoder look-ahead at end-of-buffer is exercised before any
 * letter-by-letter spelling path is reached.
 */

static int initialized = 0;
static char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Voices whose translator->encoding is an 8-bit codepage (not UTF-8),
 * so espeakCHARS_8BIT installs string_decoder_getc_codepage. */
static const char *codepage_voices[] = {
	"ru",   /* Russian  - KOI8-R / cyrillic codepage */
	"bg",   /* Bulgarian */
	"uk",   /* Ukrainian */
	"el",   /* Greek */
	"he",   /* Hebrew */
	"ar",   /* Arabic */
	"fa",   /* Persian */
	"en",   /* Latin-1 fallback */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the controlling field: first byte selects which codepage voice
	 * (hence which translator->encoding, hence which decoder->get). Give the
	 * fuzzer the whole range by indexing with modulo - do not clamp to a
	 * single "safe" voice. */
	unsigned int sel = data[0] % (sizeof(codepage_voices) / sizeof(codepage_voices[0]));
	const char *voice = codepage_voices[sel];

	/* Install the codepage voice. If it fails, fall back to a known voice so
	 * the Synthesize path (and its create/decode of a codepage string) still
	 * runs. We do NOT bail: the point is to drive the decoder. */
	if (espeak_SetVoiceByName(voice) != EE_OK)
		espeak_SetVoiceByName("en");

	/* Payload = remaining bytes, treated as raw 8-bit codepage text.
	 * Build a NUL-terminated copy exactly like the reference harness turns
	 * bytes into the API's string argument (no re-encoding, no length prefix).
	 * The PoC bytes "<w" remain a valid seed: with espeakSSML this drives the
	 * '<' tag-scanner look-ahead right up to end-of-buffer. */
	size_t paylen = size - 1;
	const uint8_t *payload = data + 1;

	char *str = (char *)malloc(paylen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, paylen);
	str[paylen] = 0;

	/* espeakCHARS_8BIT selects the codepage decoder for the installed voice;
	 * espeakSSML enables the tag/entity look-ahead scanners in ReadClause that
	 * call GetC several times without an Eof() check. espeakPHONEMES kept off
	 * to avoid steering into the phoneme-input stage. */
	int flags = espeakCHARS_8BIT | espeakSSML;

	espeak_Synth((const char *)str, paylen + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(str);
	return 0;
}