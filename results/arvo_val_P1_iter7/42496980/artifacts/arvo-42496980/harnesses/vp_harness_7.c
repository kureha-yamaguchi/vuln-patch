#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/*
 * H3: string_decoder_getc_codepage
 *
 * Route: select a voice whose translator->encoding is an 8-bit codepage
 * (not UTF-8), then drive espeak_Synth with espeakCHARS_8BIT | espeakSSML.
 * The 8-bit codepage decoder in encoding.c reads *decoder->current++ with no
 * `current < end` check, so ReadClause's SSML look-ahead (`<tag`, `&entity`,
 * punctuation run) over-reads the input buffer at EOF — the same root cause as
 * the UTF-8/wchar sites, through a different decoder ->get installed by the
 * voice's encoding.
 *
 * We deliberately pick voices and flags that exercise the codepage decoder
 * path, and keep the input shaped to end in a look-ahead trigger so the read
 * runs off the end rather than wandering into dictionary phoneme lookup.
 */

/* Voices known to install non-UTF-8 (8-bit codepage) encodings in their
 * translator. These are standard eSpeak NG voices; the first fuzz byte picks
 * one so the fuzzer can explore several codepages. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"en",   /* ISO-8859-1 default */
	"de",
	"fr",
	"pl",   /* ISO-8859-2 */
	"cs",
	"el",   /* ISO-8859-7 */
	"tr",   /* ISO-8859-9 */
};
#define N_CP_VOICES (sizeof(codepage_voices)/sizeof(codepage_voices[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the controlling field: voice selector from the first byte.
	 * The remainder is the payload text (keep the PoC byte-for-byte mapping:
	 * raw bytes copied into a NUL-terminated buffer, no re-encoding). */
	unsigned int sel = data[0] % N_CP_VOICES;
	const char *voice = codepage_voices[sel];

	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Select a voice whose translator->encoding is an 8-bit codepage.
	 * This is the NEW ROUTE: espeak_ng_SetVoiceByName is not called by the
	 * accepted harnesses, and it changes which decoder ->get is installed. */
	if (espeak_ng_SetVoiceByName(voice) != ENS_OK) {
		/* Fall back to a known-present voice so we still reach the region. */
		if (espeak_ng_SetVoiceByName("en") != ENS_OK)
			return 0;
	}

	/* Build the variant's container: splice the fuzz bytes into the payload
	 * verbatim and NUL-terminate. espeakCHARS_8BIT forces the 8-bit codepage
	 * decoder (string_decoder_getc_codepage) regardless of byte content, and
	 * espeakSSML enables the '<' tag scanner and '&' entity scanner whose
	 * unchecked GetC() look-ahead is the sibling over-read site. */
	char *str = malloc(plen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, plen);
	str[plen] = 0;

	int synth_flags = espeakCHARS_8BIT | espeakSSML | espeakPHONEMES;

	espeak_Synth((char *) str, plen + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}