#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

/*
 * H3: text_decoder_peekc / plain-text clause-terminator lookahead.
 *
 * Route: espeak_TextToPhonemes (a DIFFERENT public entry point into
 * TranslateClause -> ReadClause -> GetC -> text_decoder_getc than the
 * Synth path the reference harness drives). This entry creates its own
 * decoder via create_text_decoder / text_decoder_decode_string_multibyte
 * and loops until the text pointer becomes NULL. A fix applied on the
 * Synthesize/SpeakNextClause path does not necessarily protect it.
 *
 * We drive plain text ending in a clause terminator ("a.", "a,", etc.)
 * so the end-of-clause c_next peek happens exactly at the buffer end,
 * reaching string_decoder_getc_* with current==end through the peek path.
 *
 * The espeak_TextToPhonemes API requires an initialised translator, so we
 * always select a voice before calling it (this was the prior harness's
 * NULL-translator misuse). We also exercise the Synth path to anchor the
 * recorded PoC.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

static void ensure_init(void) {
	if (initialized)
		return;
	/* Load the espeak data that ships in the fuzzer build dir. */
	espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
	espeak_SetSynthCallback(SynthCallback);
	/* espeak_TextToPhonemes needs a valid translator; select a voice. */
	espeak_SetVoiceByName("en");
	initialized = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	/* Make sure a voice is active for the TextToPhonemes route. */
	espeak_SetVoiceByName("en");

	/* Carve a control byte for which decoder / flags are used, then use
	 * the remainder as the text payload exactly like the reference harness
	 * (raw bytes, NUL-terminated, no re-encoding). */
	uint8_t ctrl = 0;
	const uint8_t *payload = data;
	size_t plen = size;
	if (size >= 1) {
		ctrl = data[0];
		payload = data + 1;
		plen = size - 1;
	}

	/* Build a NUL-terminated copy of the text payload. */
	char *str = (char *) malloc(plen + 1);
	if (!str)
		return 0;
	if (plen)
		memcpy(str, payload, plen);
	str[plen] = 0;

	/* Select a decoder mode from the control byte so the fuzzer can reach
	 * different string_decoder_getc_* siblings. Give it the whole range. */
	int textmode;
	switch (ctrl & 0x03) {
	case 0:  textmode = espeakCHARS_AUTO;  break;
	case 1:  textmode = espeakCHARS_UTF8;  break;
	case 2:  textmode = espeakCHARS_8BIT;  break;
	default: textmode = espeakCHARS_WCHAR; break;
	}

	/* -------- NEW ROUTE: espeak_TextToPhonemes -------- */
	/* This entry does NOT honour espeakSSML, so plain-text clause-terminator
	 * and punctuation lookaheads apply. It loops advancing textptr until NULL.
	 * Text ending in a clause terminator ("a.", "a,") makes the end-of-clause
	 * c_next peek land at the buffer end. */
	{
		const void *tptr = (const void *) str;
		int phonememode = 0;
		int guard = 0;
		/* Loop until the API consumes all text (textptr -> NULL) or we
		 * have run a bounded number of iterations to keep it fast. */
		while (tptr != NULL && guard++ < 64) {
			const char *phons = espeak_TextToPhonemes(&tptr, textmode, phonememode);
			(void) phons;
			if (tptr == NULL)
				break;
		}
	}

	/* -------- ANCHOR: the recorded-PoC Synth path -------- */
	/* Re-select voice (TextToPhonemes may have shifted state) and drive the
	 * same bytes through the Synth entry with SSML enabled, mapping bytes to
	 * the API exactly as the reference harness does so the PoC stays valid. */
	espeak_SetVoiceByName("en");
	{
		int synth_flags = textmode | espeakPHONEMES | espeakSSML;
		char *str2 = (char *) malloc(plen + 1);
		if (str2) {
			if (plen)
				memcpy(str2, payload, plen);
			str2[plen] = 0;
			espeak_Synth((char *) str2, plen + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			free(str2);
		}
	}

	free(str);
	return 0;
}