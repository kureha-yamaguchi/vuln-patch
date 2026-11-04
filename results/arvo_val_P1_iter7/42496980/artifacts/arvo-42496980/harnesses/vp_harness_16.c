#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

/* Voices whose translator->encoding is an 8-bit codepage (ISO-8859-x / KOI8-R),
 * so that espeakCHARS_8BIT installs string_decoder_getc_codepage as ->get. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"el",   /* ISO-8859-7 */
	"pl",   /* ISO-8859-2 */
	"tr",   /* ISO-8859-9 */
	"cs",   /* ISO-8859-2 */
};
#define N_CPV ((int)(sizeof(codepage_voices)/sizeof(codepage_voices[0])))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* OSS-Fuzz sets ESPEAK_DATA_PATH via the project build; if the generic
		 * harness used dirname(argv[0]) we cannot replicate that here without
		 * LLVMFuzzerInitialize, so rely on the environment / default path.
		 * espeak_Initialize returning <0 would exit(); to avoid the init-time
		 * exit being counted as a harness fault we only init once and proceed. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the controlling field: first byte selects the codepage voice,
	 * giving the fuzzer the whole range over which decoder gets installed. */
	int vsel = data[0] % N_CPV;
	espeak_SetVoiceByName(codepage_voices[vsel]);

	/* The remaining bytes are the raw payload. Keep the reference harness's
	 * bytes-to-API mapping: NUL-terminated byte copy, no re-encoding, no length
	 * prefix. We splice from offset 1 so the voice-select byte is the header. */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	char *str = (char *)malloc(plen + 1);
	if (!str)
		return 0;
	if (plen)
		memcpy(str, payload, plen);
	str[plen] = 0;

	/* NEW ROUTE: espeak_TextToPhonemes -> TranslateClause -> ReadClause -> GetC
	 * -> text_decoder_getc -> string_decoder_getc_codepage.
	 * This public entry point is not exercised by any accepted harness, and it
	 * installs its own decoder over the caller's string then calls ReadClause,
	 * driving the same unchecked `current < end` look-ahead through a codepage
	 * decoder (espeakCHARS_8BIT) rather than the UTF-8 path the PoC used.
	 *
	 * We request phonememode so output stays compact and we lean on the
	 * clause-boundary / SSML look-ahead (the over-read site) rather than
	 * dragging every character through the full dictionary letter-translation
	 * stage that owns the unrelated LookupDict2 crashes. */
	int textmode = espeakCHARS_8BIT | espeakSSML;
	int phmode = 0; /* plain phoneme output, no IPA/tie expansion */

	const void *tp = (const void *)str;
	/* espeak_TextToPhonemes advances textptr across clauses; loop until the
	 * decoder has consumed all input, so the look-ahead at each clause's end
	 * (including the final clause, where current==end) is exercised. A short
	 * 8-bit payload ending in '<', '&', punctuation or a tail byte drives the
	 * unchecked read one past the copied codepage buffer. */
	int guard = 0;
	while (tp != NULL && *(const char *)tp != 0 && guard < 64) {
		espeak_TextToPhonemes(&tp, textmode, phmode);
		guard++;
	}
	/* One trailing call with the (now possibly NULL/empty) pointer still forces
	 * ReadClause to run its post-loop GetC at EOF on the codepage decoder. */
	if (tp != NULL)
		espeak_TextToPhonemes(&tp, textmode, phmode);

	free(str);
	return 0;
}