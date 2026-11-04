#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	if (argc && argv && *argv && (*argv)[0])
		filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Voices whose translator->encoding is a single-byte codepage (ISO-8859-x /
 * KOI8-R etc) rather than UTF-8.  Selecting one of these makes
 * text_decoder_decode_string_multibyte install string_decoder_getc_codepage
 * (H3) under espeakCHARS_8BIT. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"el",   /* ISO-8859-7 */
	"pl",   /* ISO-8859-2 */
	"tr",   /* ISO-8859-9 */
	"en",   /* fallback */
};

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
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

	/* Carve a control byte for voice selection; the rest is the payload
	 * that the fuzzer (and the seeded PoC "<w") mutates freely. */
	unsigned vsel = data[0] % (sizeof(codepage_voices)/sizeof(codepage_voices[0]));
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* NUL-terminated byte copy of the payload - exactly as the reference
	 * harness builds its string (no re-encoding, no length prefix). The
	 * 8BIT decoder treats every byte literally, so the fuzz bytes drive
	 * decoder->current straight at the end of this buffer. */
	char *str = (char *)malloc(plen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, plen);
	str[plen] = 0;

	/* Select a codepage voice so translator->encoding != UTF-8.
	 * This installs string_decoder_getc_codepage for espeakCHARS_8BIT. */
	espeak_SetVoiceByName(codepage_voices[vsel]);

	/* ROUTE 1 (new entry point not exercised by any accepted harness):
	 * espeak_TextToPhonemes installs its own decoder over the caller's
	 * string and drives ReadClause/GetC with end-of-text governed by the
	 * textptr update rather than Synthesize's loop (H6-style route into
	 * the same decoder region, here with the 8-bit codepage decoder H3).
	 * This reaches the unchecked decoder->current read via a path the
	 * fix behind the UTF-8/char* copy would not have hardened. */
	{
		const void *tp = (const void *)str;
		/* textmode = espeakCHARS_8BIT, phonememode plain */
		espeak_TextToPhonemes(&tp, espeakCHARS_8BIT, 0);
	}

	/* ROUTE 2 (anchor): drive the same bytes through the recorded crash's
	 * public entry point, but with espeakCHARS_8BIT so the codepage
	 * decoder (H3) is the one that performs the look-ahead over-read in
	 * the SSML tag/entity and punctuation scanners of ReadClause.
	 * The seeded "<w" PoC remains a valid trigger: '<' + alpha starts the
	 * SSML tag scanner which GetC()s past the short buffer end. */
	{
		int flags = espeakCHARS_8BIT | espeakSSML;
		espeak_Synth((const char *)str, plen + 1, 0, POS_CHARACTER, 0,
		             flags, NULL, NULL);
	}

	free(str);
	return 0;
}