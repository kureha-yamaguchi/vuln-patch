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
 * H3: string_decoder_getc_codepage.
 *
 * Root cause: the string decoders in encoding.c dereference decoder->current
 * without checking current < end, relying on every caller to Eof()-check first.
 * ReadClause's SSML tag/entity scanners and punctuation look-ahead call GetC()
 * several times in a row, so a short input drives the installed ->get past the
 * end of the copied buffer.
 *
 * This harness opens a NEW route into the region: espeak_TextToPhonemes (which
 * installs its own decoder over the caller's string and drives ReadClause via
 * TranslateClause) instead of espeak_Synth, and selects an 8-bit codepage voice
 * so that text_decoder_decode_string_multibyte installs the codepage decoder
 * (string_decoder_getc_codepage) under espeakCHARS_8BIT. The decoder over-read
 * is independent of which ->get is installed; selecting the codepage variant
 * exercises the sibling site the UTF-8/wchar fixes would not cover.
 *
 * We steer away from the dictionary letter-spelling stage (LookupDict2 /
 * single_letter crashes): inputs are treated as SSML text ending in a tag/entity
 * or lead-byte fragment, and we use word-like voices rather than forcing
 * individual-letter spelling.
 */

/* A few non-English codepage voices whose translator->encoding is an 8-bit
 * ISO-8859-x / KOI8-R style codepage, so espeakCHARS_8BIT installs the
 * codepage decoder. All are standard espeak-ng voice names. */
static const char *voices[] = {
	"ru",   /* KOI8-R */
	"pl",   /* ISO-8859-2 */
	"cs",   /* ISO-8859-2 */
	"el",   /* ISO-8859-7 */
	"ro",   /* ISO-8859-2 */
	"hu",   /* ISO-8859-2 */
	"tr",   /* ISO-8859-9 */
	"es",   /* ISO-8859-1 */
};
static const int n_voices = (int)(sizeof(voices) / sizeof(voices[0]));

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the controlling field: first byte selects the codepage voice.
	 * Give the fuzzer the whole range; map it into the table. The remaining
	 * bytes are the payload text, matching the reference harness's
	 * bytes-to-API mapping (raw copy, NUL terminated, no re-encoding). */
	unsigned sel = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	const char *vname = voices[sel % n_voices];

	/* Select a codepage voice so the 8-bit decoder is installed when we pass
	 * espeakCHARS_8BIT. If the voice is unavailable, fall back to leaving the
	 * current voice; the route still exercises the decoder, just not the
	 * codepage variant for that input. */
	espeak_ng_SetVoiceByName(vname);

	/* Build the NUL-terminated byte copy of the payload. These bytes are fed
	 * verbatim to the API, same as the reference harness, so a mutated PoC
	 * stays valid. */
	char *str = (char *)malloc(plen + 1);
	if (!str)
		return 0;
	if (plen)
		memcpy(str, payload, plen);
	str[plen] = 0;

	/* Route in via espeak_TextToPhonemes: textmode = espeakCHARS_8BIT | espeakSSML.
	 * espeakSSML enables the '<' tag and '&' entity scanners in ReadClause,
	 * which call GetC() repeatedly past the clause end -> the codepage decoder
	 * reads decoder->current without checking current < end. The 8-bit chars
	 * flag installs string_decoder_getc_codepage as ->get. */
	int textmode = espeakCHARS_8BIT | espeakSSML;
	int phonememode = 0; /* IPA off, no stress marks: plain phoneme codes */

	const void *tp = (const void *)str;
	/* espeak_TextToPhonemes advances *textptr clause by clause; drive the
	 * whole buffer so look-ahead at the final clause boundary is exercised. */
	const char *phons = espeak_TextToPhonemes(&tp, textmode, phonememode);
	(void)phons;
	while (tp != NULL && *(const char *)tp != 0) {
		const void *before = tp;
		phons = espeak_TextToPhonemes(&tp, textmode, phonememode);
		(void)phons;
		if (tp == before) /* no progress guard */
			break;
	}

	free(str);
	return 0;
}