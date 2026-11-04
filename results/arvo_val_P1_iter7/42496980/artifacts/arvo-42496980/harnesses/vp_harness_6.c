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
 * without first checking current < end; ReadClause look-ahead (SSML tag/entity
 * scan, post-loop GetC) reads one byte past the decoded input buffer.
 *
 * This harness exercises the 8-bit CODEPAGE decoder path rather than the UTF-8
 * path the recorded PoC hit: by selecting a voice whose translator->encoding is
 * a single-byte codepage (ISO-8859-x / KOI8-R) and passing espeakCHARS_8BIT,
 * Synthesize installs string_decoder_getc_codepage as decoder->get. The same
 * unchecked over-read then occurs on that decoder, through a different code
 * path and a different innermost frame than the already-found wchar crash.
 *
 * New route openers vs. the accepted set:
 *   - espeak_ng_SetVoiceByName (public entry, voices.c)  -> selects codepage voice
 *   - espeak_SetVoiceByName (public API) as fallback
 * Anchor preserved: NUL-terminated byte copy of the fuzz data handed to
 * espeak_Synth exactly as the reference harness does, so the "<w" PoC remains a
 * valid seed; flags differ (8BIT instead of UTF8) to drive the codepage branch.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Voices known to use single-byte (non-UTF-8) codepage encodings in their
 * dictionaries / translator setup. Selecting one makes Synthesize install the
 * codepage string decoder for espeakCHARS_8BIT input. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"ro",   /* ISO-8859-2 */
	"pl",   /* ISO-8859-2 */
	"cs",   /* ISO-8859-2 */
	"el",   /* ISO-8859-7 */
	"tr",   /* ISO-8859-9 */
	"en",   /* default ISO-8859-1 fallback */
};
static const size_t n_codepage_voices =
	sizeof(codepage_voices) / sizeof(codepage_voices[0]);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Carve the controlling field: first byte picks the codepage voice, so the
	 * fuzzer can explore every decoder->encoding choice. Give it the whole
	 * range; the modulo maps it onto the table without clamping to one "safe"
	 * value. The remaining bytes are the text payload (anchor mapping). */
	size_t voice_sel = 0;
	const uint8_t *payload = data;
	size_t payload_len = size;

	if (size >= 1) {
		voice_sel = (size_t)data[0] % n_codepage_voices;
		/* Keep the full byte stream as text too (including the selector byte)
		 * so the recorded "<w" PoC still produces the same text content; the
		 * selector is derived, not consumed. */
		payload = data;
		payload_len = size;
	}

	/* Select a codepage voice -> translator->encoding becomes a single-byte
	 * codepage, so the espeakCHARS_8BIT decoder is string_decoder_getc_codepage. */
	espeak_ng_STATUS vs = espeak_ng_SetVoiceByName(codepage_voices[voice_sel]);
	if (vs != ENS_OK) {
		/* Fall back to the older public setter if the ng variant failed. */
		espeak_SetVoiceByName(codepage_voices[voice_sel]);
	}

	/* Anchor: NUL-terminated byte copy, handed to espeak_Synth exactly as the
	 * reference harness does (same buffer construction, length = size+1). The
	 * only divergence is the flags: espeakCHARS_8BIT selects the codepage
	 * decoder, espeakSSML enables the tag/entity look-ahead that performs the
	 * unchecked read past end of buffer. */
	char *str = malloc(payload_len + 1);
	if (!str)
		return 0;
	memcpy(str, payload, payload_len);
	str[payload_len] = 0;

	int synth_flags = espeakCHARS_8BIT | espeakPHONEMES | espeakSSML;

	espeak_Synth((char *) str, payload_len + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);

	return 0;
}