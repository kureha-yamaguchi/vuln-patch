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
	return 0;
}

/*
 * Root cause: string_decoder_getc_utf_8 advances decoder->current past the
 * buffer end when a multibyte lead byte sits near the terminator. The boundary
 * checks use `current + N >= end` which is off-by-one for some sequences, so a
 * truncated UTF-8 sequence at end-of-buffer reads one byte beyond the heap
 * allocation that backs the decoded string.
 *
 * The reference harness drives espeak_Synth once, generically. This harness
 * keeps the exact same bytes-to-API mapping (NUL-terminated copy, same flags)
 * so the recorded 2-byte PoC "<w" stays a valid seed, but then EXPLORES the
 * SIBLING entry paths that also feed text into the same decoder/GetC/ReadClause
 * region and that no existing target reaches:
 *
 *   - sync_espeak_Char  (via espeak_Char)       -> Synthesize -> SpeakNextClause
 *   - sync_espeak_Key   (via espeak_Key)        -> Synthesize -> SpeakNextClause
 *   - espeak_TextToPhonemes                      -> TranslateClause directly
 *
 * All of these re-enter the UTF-8 string decoder with attacker-controlled,
 * possibly-truncated multibyte sequences — exactly the condition that violates
 * the assumption in string_decoder_getc_utf_8. A fix that only hardened the
 * espeak_Synth path would still crash here.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* ANCHOR: identical bytes-to-API mapping as the reference harness so the
	   recorded PoC remains a valid, crashing seed. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	/* EXPLORE: use one carved selector byte to choose a sibling entry path that
	   drives the SAME input bytes into the SAME decoder region but through API
	   surfaces no existing target reaches. Mutations of the PoC will flip this
	   selector and vary the payload. */
	if (size >= 1) {
		uint8_t sel = data[0] & 0x03;
		const char *payload = str; /* NUL-terminated copy of fuzzed bytes */

		switch (sel) {
		case 0:
			/* espeak_TextToPhonemes: reaches TranslateClause -> ReadClause ->
			   GetC -> text_decoder_getc -> string_decoder_getc_utf_8 without
			   going through SpeakNextClause/Synthesize audio machinery. The
			   textptr is advanced in place, so a truncated multibyte tail is
			   the direct trigger. */
			{
				const void *tp = (const void *)payload;
				/* Drain the whole buffer: library returns updated textptr. */
				while (tp != NULL && *(const char *)tp != 0) {
					const char *ph = espeak_TextToPhonemes(&tp, espeakCHARS_UTF8,
					                                        0 /* IPA off */);
					(void)ph;
					/* Guard against a non-advancing pointer to avoid a spin;
					   that itself would be a correctness violation of the
					   documented contract (textptr must advance past consumed
					   text or become NULL at completion). */
					static const void *prev;
					if (tp == prev) {
						fprintf(stderr,
						    "[oracle:ttp-no-advance] espeak_TextToPhonemes "
						    "did not advance textptr past consumed input\n");
						abort();
					}
					prev = tp;
				}
			}
			break;

		case 1:
			/* sync_espeak_Key via espeak_Key: Synthesize(...) with a key name,
			   another route into the decoder region. */
			espeak_Key(payload);
			break;

		case 2:
			/* sync_espeak_Char via espeak_Char: decode first codepoint of the
			   fuzzed bytes and push it through the single-character synth path. */
			{
				wchar_t wc = 0;
				/* naive lead-byte extraction; intentionally permissive so the
				   fuzzer can feed truncated/invalid sequences. */
				unsigned char c0 = (unsigned char)payload[0];
				if (c0 < 0x80) {
					wc = (wchar_t)c0;
				} else {
					/* feed a high codepoint built from available bytes */
					wc = (wchar_t)(0x80 + (c0 & 0x3F));
				}
				espeak_Char(wc);
			}
			break;

		default:
			/* re-entrant second synth to exercise decoder state reset paths */
			espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			break;
		}
	}

	free(str);
	return 0;
}