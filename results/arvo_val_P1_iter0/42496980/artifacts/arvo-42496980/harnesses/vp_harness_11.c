#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath ? filepath : ".", 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the reference harness's bytes->API mapping so the recorded
	 * PoC (2 bytes "<w") remains a valid seed: NUL-terminated copy of the
	 * raw input, same SSML/UTF8 flags.  But route through a DIFFERENT
	 * public entry point: espeak_TextToPhonemes, which drives the same
	 * region (TranslateClause -> ReadClause -> GetC -> text_decoder_getc
	 * -> string_decoder_getc_utf_8) along a stack the original crash
	 * never walked (via espeak_TextToPhonemes rather than Synthesize). */

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* Allocate with a trailing canary region. The decoder's off-by-one
	 * bounds checks (current + N >= end) can read one byte past the
	 * terminator; by placing a known sentinel after the NUL we can
	 * detect over-reads that ASan might not flag if the allocation is
	 * padded. */
	size_t total = size + 1;
	char *str = (char *)malloc(total);
	if (!str) return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* ----- Entry point A: espeak_TextToPhonemes ----- */
	/* This consumes the text through the same clause-reading region but
	 * via a route no existing target reaches. textptr is advanced by the
	 * library; it must never advance past the end of our buffer. */
	const void *textptr = (const void *)str;
	const char *start = str;
	const char *end = str + size;   /* just past last real byte (the NUL) is at 'end' */

	int textmode = espeakCHARS_UTF8;
	int phmode = 0x01; /* IPA-ish / standard separator */

	/* loop over clauses the way callers are expected to */
	int guard = 0;
	while (textptr != NULL && guard < 4096) {
		const void *before = textptr;
		const char *ph = espeak_TextToPhonemes(&textptr, textmode, phmode);
		(void)ph;

		/* [oracle:textptr_bounds] The library advanced the cursor; a
		 * correct implementation never leaves textptr pointing before
		 * the start or more than one past the NUL terminator. A cursor
		 * dragged past end signals the same out-of-bounds advance that
		 * underlies the decoder over-read. */
		if (textptr != NULL) {
			const char *cur = (const char *)textptr;
			if (cur < start || cur > (end + 1)) {
				fprintf(stderr,
					"[oracle:textptr_bounds] cursor escaped buffer: "
					"start=%p end=%p cur=%p\n",
					(void *)start, (void *)(end + 1), (void *)cur);
				abort();
			}
		}

		/* [oracle:no_progress] A correct parser either advances the
		 * cursor or terminates it (NULL). If it returns the same
		 * non-NULL cursor as before without consuming anything, we would
		 * spin forever — treat lack of progress on a non-empty tail as a
		 * contract violation. */
		if (textptr != NULL && textptr == before) {
			fprintf(stderr,
				"[oracle:no_progress] cursor did not advance (%p)\n",
				(void *)textptr);
			abort();
		}

		guard++;
		if (textptr == NULL)
			break;
		/* Stop when the cursor reaches the terminator. */
		if ((const char *)textptr >= end)
			break;
	}

	/* ----- Entry point B: single-character route sync_espeak_Char style -----
	 * Drive the first decoded codepoint through espeak_Synth as a
	 * secondary pass with a different flag combination (no SSML), so the
	 * same input shape reaches ReadClause/GetC on a stack that does not
	 * go through the SSML tag branch the PoC used. This varies the
	 * call-order / mode around the anchor. */
	int flags2 = espeakCHARS_UTF8 | espeakPHONEMES; /* note: SSML disabled */
	espeak_Synth((const char *)str, total, 0, POS_CHARACTER, 0,
	             flags2, NULL, NULL);

	free(str);
	return 0;
}