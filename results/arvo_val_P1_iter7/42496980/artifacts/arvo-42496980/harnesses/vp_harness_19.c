#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

/*
 * H3: string_decoder_getc_codepage
 *
 * Root cause under test: the string decoders in encoding.c dereference
 * decoder->current without first checking current < end, relying on callers
 * to have checked eof. ReadClause / its SSML helpers call GetC() more than
 * once in a row, driving a read one byte past the copied input buffer.
 *
 * This harness opens a NEW ROUTE: it selects an 8-bit codepage voice (so
 * translator->encoding is a single-byte codepage, not UTF-8) and feeds the
 * text with espeakCHARS_8BIT, so the installed decoder ->get is
 * string_decoder_getc_codepage rather than the utf_8 path the PoC used.
 *
 * To keep away from the unrelated LookupDict2/single_letter dictionary
 * crashes, we steer the shape: we keep the SSML tag/entity look-ahead path
 * active (that is where the over-read lives) but avoid feeding long runs of
 * plain alphabetic words that drive SpeakIndividualLetters / letter
 * dictionary lookup. We prefix the payload with a '<' so ReadClause enters
 * the SSML tag scanner (the exact look-ahead branch that over-reads), and we
 * replace ASCII letters outside of tags with high-bit codepage bytes so the
 * word-translation / letter-lookup stage is not exercised on them.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

/* 8-bit / codepage voices: their translator->encoding is a single-byte
 * codepage, so espeakCHARS_8BIT installs string_decoder_getc_codepage. */
static const char *voice_table[] = {
	"ru",   /* KOI8-R */
	"bg",   /* codepage */
	"mk",
	"el",   /* ISO-8859-7 */
	"fa",
	"ka",
	"hy",
	"sr",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* Match the reference harness setup. ESPEAK_DATA_PATH is set by
		 * the OSS-Fuzz runner's LLVMFuzzerInitialize in this project; we
		 * only initialise the library once here. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the controlling field: first byte selects the codepage voice.
	 * Give the fuzzer the whole range; map it into the table. */
	unsigned sel = data[0];
	const char *voice = voice_table[sel % (sizeof(voice_table) / sizeof(voice_table[0]))];
	espeak_SetVoiceByName(voice);

	/* Payload is the remainder of the fuzz data. */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Build the variant container: lead with '<' so ReadClause takes the
	 * SSML tag-scan look-ahead branch (c1 == '<', then GetC() in a loop plus
	 * the unconditional c2 = GetC() after). The remaining bytes are spliced
	 * in raw so the codepage decoder sees high-bit bytes near end. */
	size_t cap = plen + 2;
	char *str = (char *)malloc(cap + 1);
	if (!str)
		return 0;

	size_t ix = 0;
	str[ix++] = '<';

	for (size_t i = 0; i < plen; i++) {
		uint8_t b = payload[i];
		if (b == 0) {
			/* don't terminate early */
			b = 0xA0;
		}
		/* Keep ASCII letters out of the stream so we don't drive the
		 * word/letter dictionary-lookup stage that owns the unrelated
		 * LookupDict2 crashes; fold them into high-bit codepage bytes,
		 * which the single-byte codepage decoder maps through its table.
		 * Leave '<', '&', '/', '>', '!', '?', '#', ';' intact so the SSML
		 * tag/entity look-ahead branches stay reachable. */
		if (((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z'))) {
			b = (uint8_t)(b | 0x80);
		}
		str[ix++] = (char)b;
	}
	str[ix] = 0;

	/* Flags: espeakCHARS_8BIT selects the codepage decoder ->get; espeakSSML
	 * enables the tag/entity scanners whose unchecked look-ahead GetC() calls
	 * trigger the over-read. Deliberately not espeakPHONEMES to avoid the
	 * phoneme-input branch. */
	int synth_flags = espeakCHARS_8BIT | espeakSSML;

	espeak_Synth((char *)str, ix + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}