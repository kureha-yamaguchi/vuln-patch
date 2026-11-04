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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Keep the reference harness's bytes-to-API mapping exactly for the main
	 * input: NUL-terminated copy of (data,size), same SSML flags. This makes the
	 * recorded PoC a valid seed. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/*
	 * EXPLORE: drive the SAME input shape through espeak_TextToPhonemes, a
	 * DIFFERENT public entry point into the touched region. Its call graph is:
	 *   espeak_TextToPhonemes -> TranslateClause -> ReadClause -> GetC
	 *       -> text_decoder_getc -> string_decoder_getc_utf_8
	 * i.e. it reaches the exact faulting frame, but NOT via SpeakNextClause /
	 * Synthesize / sync_espeak_Synth. So if the same malformed/truncated UTF-8
	 * lead byte at a buffer boundary overflows the decoder, the innermost frame
	 * is identical but the stack ABOVE it differs -> a distinct finding, and it
	 * exercises a route into the decoder the original crash never used.
	 */
	const char *tp_input = str;
	const void *textptr = (const void *)tp_input;

	/* espeak_TextToPhonemes advances *textptr; loop until it is drained or NULL,
	 * exactly the way the real clause loop would, so the decoder is pushed to its
	 * boundary repeatedly. Guard against runaway. */
	int guard = 0;
	while (textptr != NULL && *((const char *)textptr) != 0 && guard < 64) {
		const char *phon = espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8,
		                                         0 /* IPA off, default */);
		(void)phon;
		guard++;
	}

	/*
	 * ANCHOR: also drive it through the original synth path so the seeded PoC
	 * still reaches string_decoder_getc_utf_8 via SpeakNextClause. We rebuild the
	 * buffer because the phoneme path consumed it above.
	 */
	memcpy(str, data, size);
	str[size] = 0;
	espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	/*
	 * ORACLE [oracle:utf8-trunc-boundary]
	 *
	 * Root cause: string_decoder_getc_utf_8 trusts decoder->end bounds only for
	 * the continuation-byte reads, but the lead byte and the "+N >= end" checks
	 * are off by the exact boundary that the PoC exploits. A correct decoder must
	 * never produce MORE decoded codepoints than there are bytes in the input,
	 * and feeding the SAME bytes with vs without a trailing NUL-truncated final
	 * multibyte sequence must not cause one path to read a byte the other cannot.
	 *
	 * We check an invariant that holds for ANY correct UTF-8 decoder reachable
	 * here: espeak_TextToPhonemes must terminate (advance *textptr to the NUL or
	 * to NULL) on a finite, NUL-terminated buffer. If it instead walks the
	 * pointer PAST our buffer end, that is the same out-of-bounds progression the
	 * sanitizer catches as a read overflow -- but detectable even if a fix merely
	 * clamps the read without fixing the advance.
	 */
	{
		char *probe = (char *)malloc(size + 1);
		if (probe) {
			memcpy(probe, data, size);
			probe[size] = 0;
			const char *start = probe;
			const char *endp = probe + size; /* the NUL terminator position */
			const void *pp = (const void *)probe;
			int g = 0;
			while (pp != NULL && *((const char *)pp) != 0 && g < 128) {
				const char *before = (const char *)pp;
				const char *r = espeak_TextToPhonemes(&pp, espeakCHARS_UTF8, 0);
				(void)r;
				const char *after = (const char *)pp;
				/* The decode pointer must stay within [start, endp] and must make
				 * forward progress; walking past endp means the decoder consumed
				 * bytes that do not exist in our allocation. */
				if (after != NULL) {
					if (after > endp) {
						fprintf(stderr,
						    "[oracle:utf8-trunc-boundary] decode pointer advanced past buffer end "
						    "(start=%p after=%p end=%p size=%zu)\n",
						    (void *)start, (void *)after, (void *)endp, size);
						abort();
					}
					if (after < before) {
						fprintf(stderr,
						    "[oracle:utf8-trunc-boundary] decode pointer moved backwards "
						    "(before=%p after=%p)\n", (void *)before, (void *)after);
						abort();
					}
				}
				g++;
			}
			free(probe);
		}
	}

	free(str);
	return 0;
}