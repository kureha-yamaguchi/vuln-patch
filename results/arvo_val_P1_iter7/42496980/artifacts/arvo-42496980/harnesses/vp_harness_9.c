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
 * without first checking current < end; callers in ReadClause/GetC look ahead
 * one char past the clause end. The PoC used the UTF-8 decoder; this harness
 * drives the SAME unchecked look-ahead through the 8-bit codepage decoder by
 * selecting a voice whose translator->encoding is a single-byte codepage and
 * feeding the text as espeakCHARS_8BIT, so string_decoder_getc_codepage runs
 * instead of string_decoder_getc_utf_8.
 *
 * Route not taken by other harnesses: espeak_SetVoiceByName to a non-UTF-8
 * (codepage) voice, then espeak_Synth with espeakCHARS_8BIT. This selects a
 * different decoder ->get installed over the input buffer and reaches the same
 * unchecked over-read at a sibling innermost frame.
 *
 * To steer away from the unrelated LookupDict2/single_letter dictionary
 * stack-overflow crashes, we constrain the payload so it does NOT drive the
 * single-letter / letter-name dictionary path with long inputs: we keep the
 * clause short and bias the controlling bytes toward look-ahead triggers
 * ('<', '&', punctuation, newline) at the very end of a tiny buffer, which is
 * exactly the shape that exercises the decoder over-read rather than the
 * dictionary letter-translation subsystem.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Voices whose translator->encoding is a single-byte codepage (not UTF-8),
 * so that espeakCHARS_8BIT installs string_decoder_getc_codepage. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"el",   /* ISO-8859-7 */
	"pl",   /* ISO-8859-2 */
	"cs",   /* ISO-8859-2 */
	"fa",   /* codepage */
	"bg",   /* codepage */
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

	/* Carve the controlling field: first byte selects which codepage voice,
	 * giving the fuzzer the whole table to explore (do not clamp to safe). */
	unsigned sel = data[0] % (sizeof(codepage_voices) / sizeof(codepage_voices[0]));
	const char *voice = codepage_voices[sel];

	/* Install a codepage voice so translator->encoding is a single-byte
	 * codepage; this makes text_decoder_decode_string_multibyte pick
	 * string_decoder_getc_codepage for espeakCHARS_8BIT input. */
	if (espeak_SetVoiceByName(voice) != EE_OK) {
		/* fall back to a voice that is still non-UTF-8 by default */
		espeak_SetVoiceByName("ru");
	}

	/* The remaining bytes are the raw 8-bit payload. Keep the clause short to
	 * stay out of the dictionary letter-translation subsystem (the source of
	 * the unrelated LookupDict2 crashes) and to keep the look-ahead trigger at
	 * the very end of the copied buffer, where the unchecked current<end read
	 * lives. Pass bytes straight through as 8-bit chars (no re-encoding), the
	 * same bytes-to-API mapping as the reference harness. */
	const uint8_t *payload = data + 1;
	size_t psize = size - 1;

	/* Cap length so we drive the decoder over-read, not long dictionary
	 * lookups. A short buffer ending in a look-ahead trigger is the shape
	 * that over-reads in string_decoder_getc_codepage. */
	if (psize > 64)
		psize = 64;

	char *str = malloc(psize + 1);
	if (!str)
		return 0;
	memcpy(str, payload, psize);
	str[psize] = 0;

	/* espeakCHARS_8BIT selects the codepage decoder path; espeakSSML enables
	 * the tag/entity look-ahead scanners in ReadClause that read past end. */
	int synth_flags = espeakCHARS_8BIT | espeakSSML;

	/* Pass size+1 the same way the reference harness does. */
	espeak_Synth((char *)str, psize + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);

	return 0;
}