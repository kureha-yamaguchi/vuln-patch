#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3 harness: string_decoder_getc_codepage.
 *
 * Route into the region: espeak_TextToPhonemes (a public entry point NOT used
 * by any accepted harness) installs its own text decoder over the caller's
 * string and drives ReadClause -> GetC -> text_decoder_getc -> the installed
 * string decoder. By selecting an 8-bit-codepage voice (translator->encoding
 * is an ISO-8859-x / KOI8 codepage) and passing espeakCHARS_8BIT, the codepage
 * string decoder string_decoder_getc_codepage is installed, which performs the
 * same unchecked *decoder->current++ read that the UTF-8 decoder does in the
 * recorded crash. ReadClause's look-ahead past the last byte (SSML '<'/'&'
 * scan, post-loop c2 = GetC()) can then over-read a codepage buffer.
 *
 * The recorded 2-byte PoC "<w" is passed to the API using the same
 * bytes-to-string mapping as the reference harness: a NUL-terminated copy of
 * (data,size), no length prefix, no re-encoding. We only change the entry
 * point, encoding flag and voice so the over-read occurs on the codepage
 * decoder path rather than the UTF-8 one.
 *
 * To avoid the unrelated dictionary / letter-spelling stack overflows
 * (LookupDict2 / single_letter), we drive espeak_TextToPhonemes, which
 * terminates after producing the phoneme string for a clause and does not run
 * the full synth/letter-spelling machinery the same way; and we keep the input
 * short so it is parsed as one clause and the decoder over-read (if any) is hit
 * before deep word translation.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

/* Codepage (non-UTF-8) voices: selecting one makes translator->encoding a
 * single-byte codepage so espeakCHARS_8BIT installs the codepage decoder. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"bg",   /* codepage */
	"el",   /* ISO-8859-7 */
	"cs",   /* ISO-8859-2 */
	"tr",   /* codepage */
	"en",   /* fallback; ISO-8859-1 style */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* Match reference harness setup. ESPEAK_DATA_PATH is expected to be
		 * provided by the OSS-Fuzz environment; do not exit on our own. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve a voice selector from the first byte, but hand the WHOLE input
	 * (including that byte) to the API as the text, so the recorded PoC bytes
	 * still reach the parser unchanged. The selector just steers which decoder
	 * is installed. */
	unsigned sel = data[0] %
		(sizeof(codepage_voices) / sizeof(codepage_voices[0]));

	espeak_SetVoiceByName(codepage_voices[sel]);

	/* NUL-terminated copy of the fuzz data, same mapping as reference harness. */
	char *str = (char *)malloc(size + 1);
	if (str == NULL)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* espeakCHARS_8BIT selects the single-byte codepage decoder for the voice's
	 * encoding; espeakSSML enables the '<' / '&' look-ahead scanners that read
	 * one char past the clause end. This is the controlling branch for H3. */
	int textmode = espeakCHARS_8BIT | espeakSSML;

	/* New route: espeak_TextToPhonemes installs its own decoder over textptr and
	 * calls ReadClause repeatedly, driving the codepage string decoder. */
	const void *textptr = (const void *)str;
	espeak_TextToPhonemes(&textptr, textmode, espeakPHONEMES_IPA);

	/* Also exercise the codepage path through the synthesis entry point so the
	 * recorded PoC's ReadClause/GetC look-ahead over-read is reached on the
	 * codepage decoder as well as via the phonemizer. */
	espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
	             textmode, NULL, NULL);

	free(str);
	return 0;
}