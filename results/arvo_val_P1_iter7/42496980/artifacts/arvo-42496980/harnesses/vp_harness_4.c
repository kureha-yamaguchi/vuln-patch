#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0; /* keep going but we never produce meaningful audio */
}

/* H2: drive string_decoder_getc_wchar via espeakCHARS_WCHAR.
 *
 * Root cause: the string decoders in encoding.c dereference decoder->current
 * without a `current < end` check, relying on callers in ReadClause/GetC to
 * have checked Eof() first. ReadClause's SSML tag/entity look-ahead and
 * post-loop GetC() calls violate that. The wchar decoder
 * (string_decoder_getc_wchar) does the same unchecked `*decoder->current++`,
 * so a 4-byte-wide over-read is reachable on a wchar_t buffer that ends
 * right at an SSML trigger.
 *
 * To stay inside the encoding/ReadClause region and NOT fall into the
 * unrelated LookupDict2 translator-lifetime UAF (which needs real
 * alphabetic words / letter spelling to be reached deep in TranslateClause),
 * we keep the wchar payload composed only of SSML trigger / punctuation /
 * control codepoints and never emit normal alphabetic words. The over-read
 * happens during ReadClause's clause scan, before dictionary word lookup.
 */

#define MAX_WCHARS 512

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* ESPEAK_DATA_PATH is set up by the project's build harness env;
		 * fall back to default search if unset. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* First byte selects the trailing SSML trigger that makes ReadClause
	 * look ahead past the clause's last character. Give the fuzzer the whole
	 * range; these are the triggers that cause GetC() to be called again
	 * without an Eof() check. */
	uint8_t sel = data[0];
	uint32_t trigger;
	switch (sel & 0x7) {
	case 0: trigger = (uint32_t)'<'; break; /* SSML tag scanner */
	case 1: trigger = (uint32_t)'&'; break; /* entity scanner */
	case 2: trigger = (uint32_t)'.'; break; /* punctuation look-ahead */
	case 3: trigger = (uint32_t)'!'; break;
	case 4: trigger = (uint32_t)'\n'; break; /* newline / paragraph */
	case 5: trigger = (uint32_t)':'; break;
	case 6: trigger = (uint32_t)';'; break;
	default: trigger = (uint32_t)'#'; break;
	}

	const uint8_t *payload = data + 1;
	size_t psize = size - 1;

	/* Build a wchar_t buffer from the fuzz bytes. We memcpy whole wchar_t
	 * units out of the payload (no transcoding: the fuzzer owns the raw
	 * codepoint values), which is exactly the espeakCHARS_WCHAR contract. */
	size_t max_units = psize / sizeof(wchar_t);
	if (max_units > MAX_WCHARS - 4)
		max_units = MAX_WCHARS - 4;

	wchar_t wbuf[MAX_WCHARS];
	size_t n = 0;

	if (max_units > 0) {
		memcpy(wbuf, payload, max_units * sizeof(wchar_t));
		n = max_units;
		/* Sanitise: avoid driving normal alphabetic words that would push
		 * execution into LookupDict2 (unrelated translator-lifetime UAF).
		 * Map any ASCII letter to a space so the clause carries only the
		 * trigger/punctuation structure we care about. Non-ASCII units are
		 * left raw so the decoder still gets exercised. */
		for (size_t i = 0; i < n; i++) {
			wchar_t c = wbuf[i];
			if ((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z'))
				wbuf[i] = L' ';
		}
	}

	/* Place the look-ahead trigger as the LAST real character so the decoder
	 * is forced to read one wchar_t past the copied content. */
	wbuf[n++] = (wchar_t)trigger;
	/* NUL terminate (string decoder stops at 0, but the look-ahead GetC can
	 * still step onto/over it depending on current<end handling). */
	wbuf[n] = 0;

	/* byte length passed to the API (size argument is unused in sync mode
	 * but we pass a faithful value as the reference harness does). */
	size_t bytelen = (n + 1) * sizeof(wchar_t);

	/* Variant call: wchar input encoding + SSML enabled, positioned at a
	 * character offset carved from the input to exercise the skip_characters
	 * / end_character_position look-ahead paths too. Do NOT enable
	 * espeakPHONEMES here to keep the clause driving through the SSML/entity
	 * scanner rather than the phoneme-input branch. */
	unsigned int flags = espeakCHARS_WCHAR | espeakSSML | espeakENDPAUSE;
	unsigned int position = (unsigned int)(sel >> 3) & 0x3; /* small skip */

	espeak_Synth((const char *)wbuf, bytelen, position, POS_CHARACTER,
	             0, flags, NULL, NULL);

	/* Anchor: also drive the raw bytes as a NUL-terminated multibyte string
	 * through the UTF-8 SSML path (the PoC's original mapping), so the seeded
	 * 2-byte "<w" PoC remains valid and the fuzzer can mutate around it. */
	{
		char *str = (char *)malloc(size + 1);
		if (str) {
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
			             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
			free(str);
		}
	}

	return 0;
}