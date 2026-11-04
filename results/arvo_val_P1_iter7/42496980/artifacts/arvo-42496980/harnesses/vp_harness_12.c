#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

/* Voices whose translator->encoding is an 8-bit codepage (not UTF-8),
 * so that with espeakCHARS_8BIT the codepage string decoder (->get =
 * string_decoder_getc_codepage) is installed over the input buffer.
 * These names resolve to real espeak-ng voices with single-byte encodings. */
static const char *codepage_voices[] = {
	"ru",   /* Russian - KOI8-R */
	"bg",   /* Bulgarian */
	"el",   /* Greek */
	"uk",   /* Ukrainian */
	"sr",   /* Serbian */
	"mk",   /* Macedonian */
	"de",   /* Latin-1 fallback */
	"fr",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* The reference harness sets ESPEAK_DATA_PATH from argv in
		 * LLVMFuzzerInitialize; OSS-Fuzz for this project installs the
		 * data beside the binary. Mirror the reference init exactly. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve a voice selector from the first byte, give the fuzzer the
	 * whole table range (not clamped to one safe value). */
	uint8_t sel = data[0];
	const char *voice = codepage_voices[sel % (sizeof(codepage_voices)/sizeof(codepage_voices[0]))];

	/* Select a codepage voice: translator->encoding becomes a single-byte
	 * codepage, so text_decoder_decode_string_multibyte with espeakCHARS_8BIT
	 * installs string_decoder_getc_codepage as decoder->get. */
	if (espeak_SetVoiceByName(voice) != EE_OK) {
		/* fall back to a known-present voice so we still drive the route */
		espeak_SetVoiceByName("en");
	}

	/* The remaining bytes are the payload. Copy to a NUL-terminated buffer,
	 * exactly like the reference harness (same bytes-to-API mapping). */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	char *str = (char *) malloc(plen + 1);
	if (!str)
		return 0;
	if (plen)
		memcpy(str, payload, plen);
	str[plen] = 0;

	/* Flags: 8BIT selects the codepage decoder ->get (H3 variant);
	 * SSML enables the '<' tag / '&' entity look-ahead scanners that call
	 * GetC several times in a row without an Eof() check. We deliberately
	 * do NOT set espeakPHONEMES here — we want the clause reader's look-ahead,
	 * not phoneme-input parsing. */
	int flags = espeakCHARS_8BIT | espeakSSML;

	/* NEW ROUTE: espeak_TextToPhonemes drives TranslateClause -> ReadClause ->
	 * GetC -> text_decoder_getc -> string_decoder_getc_codepage through a
	 * different public entry point than espeak_Synth. Here end-of-text is
	 * driven by the textptr update rather than Synthesize's loop, so an
	 * unchecked look-ahead read past end is reachable along a path the
	 * reported PoC's espeak_Synth route did not take.
	 *
	 * phonememode 0: plain phoneme output, minimal downstream formatting. */
	const void *tp = (const void *) str;
	const char *phonemes = espeak_TextToPhonemes(&tp, flags, 0);
	(void) phonemes;

	/* Drain any additional clauses through the same codepage decoder, so the
	 * look-ahead at each clause boundary is exercised repeatedly. textptr is
	 * advanced by the library; stop when it reaches end or doesn't advance. */
	int guard = 0;
	while (tp != NULL && *((const char *) tp) != 0 && guard++ < 64) {
		const void *before = tp;
		phonemes = espeak_TextToPhonemes(&tp, flags, 0);
		(void) phonemes;
		if (tp == before)
			break;
	}

	free(str);
	return 0;
}