#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

/* Voices whose translator->encoding is an 8-bit codepage (ISO-8859-x / KOI8-R),
 * so that with espeakCHARS_8BIT the codepage string decoder (string_decoder_getc_codepage)
 * is installed and its unchecked *decoder->current++ read is exercised. */
static const char *const codepage_voices[] = {
	"ru",   /* KOI8-R */
	"el",   /* ISO-8859-7 */
	"pl",   /* ISO-8859-2 */
	"cs",   /* ISO-8859-2 */
	"tr",   /* ISO-8859-9 */
	"fi",   /* ISO-8859-1 */
	"de",
	"fr",
};
#define N_VOICES (int)(sizeof(codepage_voices)/sizeof(codepage_voices[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* Mirror the reference harness init so espeak-ng-data is found.
		 * LLVMFuzzerInitialize sets ESPEAK_DATA_PATH; here we also fall back
		 * to the standard install path so espeak_Initialize never exits. */
		espeak_ng_InitializePath(NULL);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) <= 0) {
			/* give up silently rather than let the library exit() on us */
			return 0;
		}
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the voice selector from the first byte (give the fuzzer the whole
	 * table range), the remainder is the clause payload. */
	int vsel = data[0] % N_VOICES;
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Select a codepage voice so translator->encoding is a non-UTF-8 codepage.
	 * If selection fails, the default voice still drives the region. */
	espeak_SetVoiceByName(codepage_voices[vsel]);

	/* NUL-terminated byte copy of the fuzz payload, exactly like the reference
	 * harness turns bytes into the API string (no re-encoding, no length prefix).
	 * The PoC "<w" lands here directly when size>=3. */
	char *str = malloc(plen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, plen);
	str[plen] = 0;

	/* ROUTE: espeak_TextToPhonemes installs its own decoder over the caller's
	 * string and runs ReadClause/GetC repeatedly, reaching the string codepage
	 * decoder's unchecked read.  espeakCHARS_8BIT selects the codepage ->get.
	 * espeakSSML enables the tag/entity look-ahead scanners that read past end.
	 *
	 * Using TextToPhonemes (not Synth) deliberately avoids the audio synthesis
	 * and dictionary letter-translation stages (LookupDict2 / single_letter),
	 * steering crashes toward the decoder over-read this set targets. */
	int textmode = espeakCHARS_8BIT | espeakSSML;
	int phonememode = 0x02; /* IPA output, no translation announcement noise */

	const void *textptr = (const void *)str;
	while (textptr != NULL) {
		const char *phons = espeak_TextToPhonemes(&textptr, textmode, phonememode);
		(void) phons;
		/* espeak_TextToPhonemes advances textptr across clauses and sets it
		 * NULL at end; loop drives repeated ReadClause invocations (re-entrant
		 * use with carried ungot/decoder state), another way to reach GetC at
		 * end-of-text. */
	}

	free(str);
	return 0;
}