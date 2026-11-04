#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3: string_decoder_getc_codepage
 *
 * Root cause: the string decoders in encoding.c dereference decoder->current
 * without first checking current < end, trusting every caller to have checked
 * Eof() before each read. ReadClause's look-ahead helpers break that: they call
 * GetC() several times in a row at or past the clause's last character.
 *
 * This harness drives the SAME unchecked-read defect through the 8-bit codepage
 * decoder (string_decoder_getc_codepage) instead of the UTF-8 decoder the PoC
 * hit. We do that by:
 *   - selecting a non-UTF-8 voice (ISO-8859-x / KOI8-R codepage), so that
 *     translator->encoding installs the codepage ->get handler, and
 *   - passing espeakCHARS_8BIT so text_decoder_decode_string_multibyte picks the
 *     8-bit codepage decoder for the input buffer.
 *
 * NEW ROUTE: no accepted harness calls espeak_SetVoiceByName; selecting a
 * codepage voice before espeak_Synth is the distinct route into the encoding.c
 * decoders along the 8-bit path, not the UTF-8 path.
 *
 * We deliberately avoid driving the dictionary / letter-translation stage
 * (LookupDict2 / single_letter / TranslateRules) which produces unrelated
 * stack-buffer-overflows: we keep inputs short and SSML-flavoured so ReadClause's
 * tag/entity/punctuation look-ahead fires at end-of-buffer before heavy word
 * translation, and we never spell out individual letters via long alnum runs.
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

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Codepage / 8-bit voices: selecting one of these makes translator->encoding a
 * non-UTF-8 codepage, so the 8-bit codepage decoder is installed. */
static const char *voices[] = {
	"ru",   /* Russian - KOI8-R / codepage */
	"zh",   /* Chinese - big5 / codepage dialects */
	"ja",   /* Japanese - codepage */
	"ko",   /* Korean - codepage */
	"zhy",  /* Cantonese */
	"en",   /* fallback baseline */
};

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

	/* Carve the controlling field: first byte selects the voice (and thereby
	 * the codepage decoder installed over the input). Give the fuzzer the whole
	 * range; do not clamp it to "safe" values. */
	uint8_t sel = data[0];
	const char *voice = voices[sel % (sizeof(voices) / sizeof(voices[0]))];

	/* Select the codepage voice: this installs translator->encoding so that
	 * espeakCHARS_8BIT drives string_decoder_getc_codepage for the input. */
	espeak_SetVoiceByName(voice);

	/* Remaining bytes are the payload. Keep the reference harness's bytes->API
	 * mapping: NUL-terminated byte copy of the fuzz data, passed as the text
	 * with length size+1. The PoC "<w" stays a valid seed: '<' + alpha triggers
	 * the SSML tag scanner's look-ahead at end-of-buffer. */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	char *str = malloc(plen + 1);
	if (!str)
		return 0;
	if (plen)
		memcpy(str, payload, plen);
	str[plen] = 0;

	/* espeakCHARS_8BIT selects the 8-bit codepage decoder for the input buffer;
	 * espeakSSML enables the tag/entity look-ahead scanners that read past end.
	 * We intentionally omit espeakPHONEMES to keep per-input work small. */
	int synth_flags = espeakCHARS_8BIT | espeakSSML;

	espeak_Synth((char *)str, plen + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);

	return 0;
}