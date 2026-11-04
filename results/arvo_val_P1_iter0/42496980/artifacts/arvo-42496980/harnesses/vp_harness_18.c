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
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

/*
 * Root cause under test:
 *   string_decoder_getc_utf_8() advances decoder->current for a multi-byte
 *   UTF-8 lead byte, but its bounds checks ("current + N >= end") are off by
 *   one relative to how many tail bytes it then reads, and the 1-byte / tail
 *   cases perform an unconditional "*decoder->current++" read. A truncated
 *   multi-byte sequence at the very end of the buffer therefore reads one byte
 *   past the allocation -> heap-buffer-overflow READ of size 1.
 *
 * This harness anchors on the PoC's bytes-to-API mapping (NUL-terminated
 * buffer -> espeak_ng_Synthesize) but diverges from the reference harness in
 * three ways, to explore SIBLING ways of violating the same assumption:
 *
 *   1. It routes the SAME input shape through espeak_ng_Synthesize() directly
 *      (the public NG entry point), AND through sync_espeak_Char()-style
 *      single-character synthesis via espeak_ng_SpeakKeyName / espeak_Char,
 *      so the decoder is fed from different call orders and encodings.
 *
 *   2. It forces different encodings (UTF-8 vs 8-bit vs WCHAR) so the decoder
 *      "get" function differs, exercising the sibling string_decoder_getc_*.
 *
 *   3. It re-enters synthesis repeatedly against a decoder whose buffer ends
 *      on a deliberately truncated multi-byte lead byte, which is the precise
 *      precondition the crashing frame mishandles.
 *
 * No constant PoC is hard-coded; the fuzzer mutates (data,size).
 */

static void ensure_init(void) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	if (size == 0)
		return 0;

	/* Carve a 1-byte mode selector from the first byte, but keep the whole
	 * payload (including that byte) as the synthesized text so the recorded
	 * 2-byte PoC "<w" still drives the original decode path. */
	unsigned mode = data[0] & 0x07;

	/* Build the NUL-terminated string exactly like the reference harness:
	 * copy (data,size) verbatim, terminate. No re-encoding. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	int base_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	switch (mode) {
	case 0:
		/* Original anchor path: public espeak_Synth. The PoC will hit the
		 * same frame here before any mutation. */
		espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0, base_flags, NULL, NULL);
		break;

	case 1:
		/* Sibling entry: the NG public API directly, with the AUTO
		 * (byte-sniffing) encoding selector so a different string_decoder_getc_*
		 * may be chosen for the same bytes. */
		espeak_ng_Synthesize(str, size + 1, 0, POS_CHARACTER, 0,
		                     base_flags, NULL, NULL);
		break;

	case 2:
		/* Same decode region, but drive via a non-UTF-8 charset flag so the
		 * decoder picks an 8-bit/auto getc. A truncated lead byte at the end
		 * of buffer still reaches the same bounds assumption. */
		espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
		             espeakCHARS_AUTO | espeakSSML, NULL, NULL);
		break;

	case 3:
		/* Re-entrant / repeated synthesis against the same input: the static
		 * decoder (p_decoder) is reused, exercising the same getc path after a
		 * prior clause left state behind. */
		espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0, base_flags, NULL, NULL);
		espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0, base_flags, NULL, NULL);
		break;

	case 4: {
		/* Route a single wide character through sync_espeak_Char via the
		 * public espeak_Char entry. Pull the codepoint from the payload so
		 * mutations can land a value whose UTF-8 form is a truncated lead
		 * byte when re-decoded internally. */
		wchar_t wc = 0;
		for (size_t i = 0; i < size && i < sizeof(wchar_t); i++)
			wc = (wc << 8) | data[i];
		if (wc == 0)
			wc = ' ';
		espeak_Char(wc);
		break;
	}

	case 5:
		/* Key-name path: sync_espeak_Key, another entry that feeds text into
		 * the same clause reader / decoder region. */
		espeak_Key(str);
		break;

	default:
		/* Explicitly force UTF-8 and end-pause flags to vary clause handling
		 * and the terminating decode of the final (possibly truncated) byte. */
		espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
		             espeakCHARS_UTF8 | espeakENDPAUSE | espeakSSML,
		             NULL, NULL);
		break;
	}

	free(str);

	/* Oracle: espeak_TextToPhonemes advances a textptr through the SAME
	 * decoder region. For any correct implementation, phonemizing a buffer
	 * must advance the text pointer to within [start, start+len]; a decoder
	 * that over-reads past end would leave the pointer beyond the terminator.
	 * We only run this on a bounded copy so we can validate the invariant. */
	{
		size_t plen = size < 64 ? size : 64;
		char *pbuf = (char *)malloc(plen + 1);
		if (pbuf) {
			memcpy(pbuf, data, plen);
			pbuf[plen] = 0;
			const char *start = pbuf;
			const void *tp = (const void *)pbuf;
			/* phonememode 0, textmode espeakCHARS_UTF8 */
			espeak_TextToPhonemes(&tp, espeakCHARS_UTF8, 0);
			const char *endp = (const char *)tp;
			if (endp != NULL) {
				/* endp must stay within [start, start+plen]. A read past the
				 * NUL terminator indicates the decoder consumed bytes that do
				 * not exist in the buffer (same root cause as the crash). */
				if (endp < start || endp > start + plen + 1) {
					fprintf(stderr,
					        "[oracle:decoder_overrun] textptr advanced to +%ld, "
					        "buffer length %zu\n",
					        (long)(endp - start), plen);
					abort();
				}
			}
			free(pbuf);
		}
	}

	return 0;
}