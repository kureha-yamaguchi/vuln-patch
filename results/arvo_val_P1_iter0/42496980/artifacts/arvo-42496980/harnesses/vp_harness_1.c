#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* ESPEAK_DATA_PATH may be set by the OSS-Fuzz runner; fall back
		 * gracefully if initialization with the default path works. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the reference harness's bytes->API mapping so the recorded PoC
	 * (the 2 bytes "<w") remains a valid seed: copy the raw bytes into a
	 * NUL-terminated buffer and feed it straight to espeak_Synth as text.
	 * This is exactly how the decoder's buffer gets sized, so a truncated
	 * multibyte sequence at the tail reproduces the overrun in
	 * string_decoder_getc_utf_8. */

	/* carve one control byte to pick an entry-point / mode, keeping the
	 * remaining bytes as the verbatim payload (so mutation of the PoC
	 * stays meaningful). */
	int mode_sel = 0;
	const uint8_t *payload = data;
	size_t payload_size = size;
	if (size >= 1) {
		mode_sel = data[0] & 0x07;
		/* Still include the control byte in the payload for the common
		 * path so the exact PoC bytes survive: only strip it for the
		 * alternate modes, keeping at least the anchor path pristine. */
	}

	/* --- Anchor path: verbatim bytes, SSML enabled (matches PoC) --- */
	{
		char *str = malloc(size + 1);
		if (!str) return 0;
		memcpy(str, data, size);
		str[size] = 0;

		int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
		espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
		free(str);
	}

	if (size < 1)
		return 0;

	/* --- Sibling exploration: drive the SAME input through other
	 * public entry points / modes that all funnel into
	 * Synthesize -> SpeakNextClause -> TranslateClause -> ReadClause ->
	 * GetC -> text_decoder_getc -> string_decoder_getc_utf_8, i.e. the
	 * same decoder consuming the same (possibly truncated) multibyte
	 * tail, but reached along paths the current target never exercises. */

	payload = data + 1;
	payload_size = size - 1;

	char *str2 = malloc(payload_size + 1);
	if (!str2) return 0;
	memcpy(str2, payload, payload_size);
	str2[payload_size] = 0;

	switch (mode_sel) {
	case 0:
		/* AUTO encoding detection path (no espeakCHARS_UTF8): lets the
		 * decoder choose UTF-8 by sniffing, still reaching the same
		 * string_decoder_getc_utf_8 on truncated tails. */
		espeak_Synth((const char *)str2, payload_size + 1, 0,
		             POS_CHARACTER, 0,
		             espeakCHARS_AUTO | espeakSSML, NULL, NULL);
		break;

	case 1:
		/* No SSML, no phonemes: plain text path through ReadClause.
		 * Exercises GetC loops that are not gated by '<' tag handling. */
		espeak_Synth((const char *)str2, payload_size + 1, 0,
		             POS_CHARACTER, 0,
		             espeakCHARS_UTF8, NULL, NULL);
		break;

	case 2:
		/* SSML + phonemes but UTF-8 forced, with an end_position set.
		 * end_character_position affects the ReadClause termination,
		 * varying how far the decoder advances past the buffer. */
		espeak_Synth((const char *)str2, payload_size + 1, 0,
		             POS_CHARACTER, (unsigned)(payload_size + 4),
		             espeakCHARS_UTF8 | espeakSSML | espeakPHONEMES,
		             NULL, NULL);
		break;

	case 3:
		/* Mark-based synthesis: sync_espeak_Synth_Mark -> Synthesize,
		 * a distinct route-in listed in the reachable region. */
		espeak_Synth_Mark((const char *)str2, payload_size + 1,
		                   "mark", 0,
		                   espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
		break;

	case 4:
		/* espeak_TextToPhonemes: a separate route that calls
		 * TranslateClause directly, bypassing the audio generation
		 * loop but still running the decoder over the same text. */
		{
			const void *tp = (const void *)str2;
			/* textmode: espeakCHARS_UTF8, phonememode: IPA bit */
			espeak_TextToPhonemes(&tp, espeakCHARS_UTF8, 0);
		}
		break;

	case 5:
		/* Repeated / re-entrant use: run the same text twice back to
		 * back to catch stale decoder / ungot-char state that the
		 * decoder path depends on across clauses. */
		espeak_Synth((const char *)str2, payload_size + 1, 0,
		             POS_CHARACTER, 0,
		             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
		espeak_Synth((const char *)str2, payload_size + 1, 0,
		             POS_CHARACTER, 0,
		             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
		break;

	case 6:
		/* Skip characters (POS_CHARACTER with a position): drives the
		 * skip_characters branch in ReadClause which keeps calling
		 * GetC while discarding, another way to walk off the tail. */
		espeak_Synth((const char *)str2, payload_size + 1,
		             (unsigned)(payload_size),
		             POS_CHARACTER, 0,
		             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
		break;

	default:
		/* 16-bit encoding declared but fed raw bytes: the decoder is
		 * selected by translator->encoding, but exercising the UTF-8
		 * forced path with word-position skipping stresses GetC loops
		 * differently. */
		espeak_Synth((const char *)str2, payload_size + 1, 1,
		             POS_WORD, 0,
		             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
		break;
	}

	free(str2);
	return 0;
}