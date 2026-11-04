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

static void ensure_init(void) {
	if (!initialized) {
		/* Use the data path baked into the OSS-Fuzz build dir if present;
		   fall back to default search. */
		const char *p = getenv("ESPEAK_DATA_PATH");
		(void)p;
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	/* Keep the reference harness bytes->API mapping: NUL-terminated copy of
	   the raw fuzzer bytes, no re-encoding, no length prefix. This keeps the
	   recorded PoC ("<w") valid as a seed. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	if (size)
		memcpy(str, data, size);
	str[size] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/*
	 * SIBLING PATH: espeak_TextToPhonemes.
	 *
	 * This routes the SAME input shape through a DIFFERENT public entry point.
	 * espeak_TextToPhonemes -> TranslateClause -> ReadClause -> GetC ->
	 * text_decoder_getc -> string_decoder_getc_utf_8, i.e. it drives the very
	 * same UTF-8 string decoder that the original crash blames, but the stack
	 * to the fault differs (no SpeakNextClause / Synthesize / sync_espeak_Synth
	 * frames). If the decoder's end-of-buffer handling is wrong for a lead byte
	 * sitting near the terminator, the heap-buffer-overflow surfaces here too.
	 *
	 * espeak_TextToPhonemes takes a pointer-to-pointer and advances it; it must
	 * be looped until the text is exhausted so the decoder walks the full buffer
	 * (including the dangerous tail region).
	 */
	{
		const void *textptr = (const void *)str;
		int textmode = espeakCHARS_UTF8;
		int phonememode = 0; /* IPA off, plain phoneme string */

		const char *ph;
		int guard = 0;
		const void *prev = NULL;

		do {
			prev = textptr;
			ph = espeak_TextToPhonemes(&textptr, textmode, phonememode);

			/*
			 * [oracle:ttp-advance] espeak_TextToPhonemes must make forward
			 * progress: either it consumes some input (textptr advances) or it
			 * reaches the end (textptr == NULL). A pointer that neither advances
			 * nor nulls out while input remains means the decoder got stuck at a
			 * byte it could neither consume nor skip -- the same bad-boundary
			 * state the overflow stems from, observable without a sanitizer trap.
			 */
			if (textptr != NULL && textptr == prev) {
				fprintf(stderr,
				        "[oracle:ttp-advance] espeak_TextToPhonemes made no progress "
				        "(ptr stuck at %p), ph=%s\n",
				        textptr, ph ? ph : "(null)");
				abort();
			}

			if (++guard > 4096)
				break; /* bounded: don't spin forever on pathological input */
		} while (textptr != NULL);
	}

	/*
	 * SECOND PATH, re-entrant: feed the identical bytes through espeak_Synth as
	 * well, but AFTER the TextToPhonemes pass. This exercises decoder teardown /
	 * re-create interaction (create_text_decoder reuse) with the same payload,
	 * a call ordering the reference harness never performs.
	 */
	espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}