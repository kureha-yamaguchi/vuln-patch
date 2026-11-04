#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		const char *p = getenv("ESPEAK_DATA_PATH");
		if (!p)
			setenv("ESPEAK_DATA_PATH", ".", 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Use the first byte to select which route / flag combination to drive,
	 * so the fuzzer can explore the different multi-byte branches of
	 * string_decoder_getc_utf_8 and both callers of TranslateClause/ReadClause.
	 * The remainder is the payload, mapped to the API exactly as the
	 * reference harness maps it (raw bytes -> NUL-terminated buffer, no
	 * re-encoding), so the recorded PoC stays a valid seed. */
	uint8_t selector = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Copy payload into a NUL-terminated buffer. This mirrors the reference
	 * harness: str[size] = 0; text length passed as plen+1. The decoder's
	 * end pointer is derived from this length, which is exactly the boundary
	 * string_decoder_getc_utf_8 can read past. */
	char *str = (char *)malloc(plen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, plen);
	str[plen] = 0;

	/* Choose encoding flag: UTF-8 is the path that reaches
	 * string_decoder_getc_utf_8. Vary the SSML/PHONEMES flags so the clause
	 * reader walks different branches around the same decode boundary. */
	int synth_flags = espeakCHARS_UTF8;
	if (selector & 0x01) synth_flags |= espeakSSML;
	if (selector & 0x02) synth_flags |= espeakPHONEMES;
	if (selector & 0x04) synth_flags |= espeakENDPAUSE;

	switch (selector & 0x30) {
	case 0x00:
		/* Most direct route: espeak_Synth -> espeak_ng_Synthesize ->
		 * sync_espeak_Synth -> Synthesize -> SpeakNextClause ->
		 * TranslateClause -> ReadClause -> GetC -> text_decoder_getc ->
		 * string_decoder_getc_utf_8. This is the anchor path of the PoC. */
		espeak_Synth((const char *)str, plen + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
		break;

	case 0x10: {
		/* Sibling route: espeak_TextToPhonemes is the OTHER caller of
		 * TranslateClause -> ReadClause -> GetC -> text_decoder_getc ->
		 * string_decoder_getc_utf_8, exercising the same decode boundary
		 * along a call path the Synth route never takes. */
		const void *textptr = (const void *)str;
		int textmode = synth_flags;
		int phonememode = (selector & 0x40) ? espeakPHONEMES_IPA : 0;
		/* Drain the whole input; textptr advances clause by clause. */
		int guard = 0;
		while (textptr != NULL && *((const char *)textptr) != 0 && guard++ < 4096) {
			const char *ph = espeak_TextToPhonemes(&textptr, textmode, phonememode);
			(void)ph;
		}
		break;
	}

	default:
		/* Re-entrant use through espeak_Synth with position offsets, which
		 * sets skip_characters/end_character_position and drives GetC /
		 * text_decoder_getc past different clause boundaries. */
		espeak_Synth((const char *)str, plen + 1,
		             (unsigned int)(selector & 0x0f), POS_CHARACTER,
		             (unsigned int)(plen > 2 ? plen - 1 : 0),
		             synth_flags, NULL, NULL);
		break;
	}

	free(str);
	return 0;
}