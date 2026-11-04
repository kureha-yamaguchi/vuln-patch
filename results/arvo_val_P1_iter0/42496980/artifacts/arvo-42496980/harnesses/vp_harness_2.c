#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

static void ensure_init(void) {
	if (!initialized) {
		const char *data_path = getenv("ESPEAK_DATA_PATH");
		(void)data_path;
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	/* Carve a one-byte selector from the head of the input to choose which
	 * entry point drives the same parsed state into the decoder/clause path.
	 * The remaining bytes are the payload, mapped to the API the SAME way
	 * the reference harness does: a NUL-terminated byte string passed as
	 * UTF-8 text. This keeps the recorded PoC a valid seed (the selector
	 * byte is consumed by mutation; with the exact PoC the whole buffer is
	 * still forwarded through espeak_Synth on the default branch). */

	/* Build NUL-terminated copy of the entire input (anchor mapping). */
	char *full = malloc(size + 1);
	if (!full)
		return 0;
	if (size)
		memcpy(full, data, size);
	full[size] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* Primary anchor path: exactly the reference harness mapping. */
	espeak_Synth((char *)full, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	/* EXPLORE: drive the same bytes through sibling entry points and
	 * alternate flag/position combinations that reach the very same
	 * ReadClause -> GetC -> text_decoder_getc -> string_decoder_getc_utf_8
	 * chain along paths the generic harness never exercises. We derive a
	 * selector from the first payload byte so the fuzzer can steer this. */
	uint8_t sel = (size > 0) ? data[0] : 0;

	switch (sel & 0x07) {
	case 0: {
		/* espeak_TextToPhonemes: routes into TranslateClause -> ReadClause
		 * without going through SpeakNextClause/Synthesize. Same decoder. */
		const void *tp = full;
		const char *ph = espeak_TextToPhonemes(&tp, espeakCHARS_UTF8,
		                                        0 /* IPA off */);
		(void)ph;
		break;
	}
	case 1: {
		/* Non-SSML, raw bytes as auto-detected charset. */
		espeak_Synth((char *)full, size + 1, 0, POS_CHARACTER, 0,
		             espeakCHARS_AUTO, NULL, NULL);
		break;
	}
	case 2: {
		/* Skip-characters path: exercises the count_characters /
		 * end_character_position logic in ReadClause while still decoding. */
		espeak_Synth((char *)full, size + 1, 1, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
		break;
	}
	case 3: {
		/* End-position bounded synth: another ReadClause early-exit route. */
		espeak_Synth((char *)full, size + 1, 0, POS_CHARACTER,
		             (unsigned int)(size + 2), synth_flags, NULL, NULL);
		break;
	}
	case 4: {
		/* UTF-8 forced with 8-bit charset treatment to vary decoder get(). */
		espeak_Synth((char *)full, size + 1, 0, POS_CHARACTER, 0,
		             espeakCHARS_8BIT | espeakSSML, NULL, NULL);
		break;
	}
	case 5: {
		/* Re-entrant use: synth twice to probe stale decoder state reuse. */
		espeak_Synth((char *)full, size + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
		espeak_Synth((char *)full, size + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
		break;
	}
	case 6: {
		/* Phoneme-input mode changes clause parsing branches in ReadClause. */
		espeak_Synth((char *)full, size + 1, 0, POS_CHARACTER, 0,
		             espeakCHARS_UTF8 | espeakPHONEMES, NULL, NULL);
		break;
	}
	case 7: {
		/* Word-position skip variant. */
		espeak_Synth((char *)full, size + 1, 1, POS_WORD, 0,
		             synth_flags, NULL, NULL);
		break;
	}
	default:
		break;
	}

	free(full);
	return 0;
}