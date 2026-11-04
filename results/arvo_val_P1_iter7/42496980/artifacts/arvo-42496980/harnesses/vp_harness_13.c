#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3: string_decoder_getc_codepage.
 *
 * Route: select a voice whose translator->encoding is an 8-bit codepage
 * (e.g. Russian "ru" -> KOI8-R, or an ISO-8859-x voice), then drive
 * espeak_Synth with espeakCHARS_8BIT | espeakSSML so the codepage string
 * decoder's ->get is installed. The ReadClause SSML look-ahead
 * (c1 = GetC() loops, post-loop c2 = GetC()) then reads *decoder->current
 * one byte past the copied input buffer, triggering the same unchecked
 * `current < end` over-read as the UTF-8 PoC — but through the codepage
 * decoder, a path a UTF-8-only fix would miss.
 *
 * We take the direct route first (espeak_Synth with 8BIT+SSML), and before
 * reaching the anchored crash we also exercise espeak_TextToPhonemes
 * (a sibling public entry point not used by any accepted harness) over the
 * same bytes, opening a distinct route into ReadClause/GetC/the decoders.
 *
 * To avoid the unrelated LookupDict2/single_letter dictionary crashes that
 * plague long clause translation, we keep the clause short: we cap the
 * payload length so TranslateClause does little word-translation work, and
 * we steer the SSML content toward tag/entity scanning (the decoder look-ahead)
 * rather than long alphabetic runs that feed the letter-translation stage.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

/* Voices whose encoding is an 8-bit codepage (not UTF-8). */
static const char *const codepage_voices[] = {
	"ru",   /* KOI8-R */
	"bg",   /* likely codepage */
	"zh",
	"el",   /* Greek */
	"fa",
	"hy",
	"ka",
	"ru",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* OSS-Fuzz build sets ESPEAK_DATA_PATH; initialise once. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the controlling field: first byte selects the codepage voice. */
	uint8_t sel = data[0];
	const char *voice =
	    codepage_voices[sel % (sizeof(codepage_voices) / sizeof(codepage_voices[0]))];

	/* Payload is the remainder. Keep it short to stay in the decoder
	 * look-ahead region and out of heavy word/letter translation. */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;
	if (plen > 48)
		plen = 48;

	/* Install an 8-bit codepage decoder by selecting a codepage voice.
	 * This is what makes string_decoder_getc_codepage the ->get in use
	 * when flags carry espeakCHARS_8BIT. */
	espeak_SetVoiceByName(voice);

	int flags = espeakCHARS_8BIT | espeakSSML | espeakPHONEMES;

	/* Route 1 (new, not used by accepted harnesses): drive the same bytes
	 * through espeak_TextToPhonemes, a separate public entry point into
	 * ReadClause/GetC that installs its own decoder over the caller's
	 * string. This opens a distinct route into the region before the
	 * anchored synth call. */
	{
		char *tp = malloc(plen + 1);
		if (tp) {
			memcpy(tp, payload, plen);
			tp[plen] = 0;
			const void *textptr = tp;
			/* textmode = espeakCHARS_8BIT, phonememode = 0 */
			(void)espeak_TextToPhonemes(&textptr, espeakCHARS_8BIT, 0);
			free(tp);
		}
	}

	/* Re-select the codepage voice (TextToPhonemes may have perturbed state). */
	espeak_SetVoiceByName(voice);

	/* Anchor route: NUL-terminated byte copy, passed the same way the
	 * reference harness passes it, with 8BIT+SSML so the codepage decoder
	 * is exercised through the SSML look-ahead in ReadClause. */
	{
		char *str = malloc(plen + 1);
		if (str) {
			memcpy(str, payload, plen);
			str[plen] = 0;
			espeak_Synth((char *)str, plen + 1, 0, POS_CHARACTER, 0,
			             flags, NULL, NULL);
			free(str);
		}
	}

	return 0;
}