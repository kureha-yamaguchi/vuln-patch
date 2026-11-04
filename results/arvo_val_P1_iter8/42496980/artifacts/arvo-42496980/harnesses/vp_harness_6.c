#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3: text_decoder_peekc — plain-text clause-terminator lookahead.
 *
 * Route: espeak_Synth / espeak_TextToPhonemes with NON-SSML text ending in
 * clause punctuation ("a.", "a,") so ReadClause's end-of-clause c_next peek
 * reaches the decoder getc at the buffer end. The root cause is the per-encoding
 * getc routines dereferencing *decoder->current without first checking
 * text_decoder_eof(); ReadClause's lookahead paths call GetC()/peek past the end.
 *
 * New route vs. accepted set:
 *   - calls espeak_TextToPhonemes (a public entry not exercised by any prior
 *     harness) which builds its own decoder and drives TranslateClause ->
 *     ReadClause -> GetC along a second path the Synthesize-side fix may miss;
 *   - drops espeakSSML so the plain-text punctuation/peek lookahead applies;
 *   - uses espeakCHARS_AUTO so the auto decoder's current<end assumption is hit.
 *
 * Earlier failures fixed here:
 *   - never call espeak_TextToPhonemes before selecting a voice (translator==NULL
 *     SEGV): we call espeak_SetVoiceByName("en") during init;
 *   - never call espeak_Initialize with a NULL/unknown data path that makes it
 *     exit(): we set ESPEAK_DATA_PATH from the binary's own directory first.
 */

static int initialized = 0;
static char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	(void)argc;
	if (argv && *argv && (*argv)[0])
		filepath = dirname(strdup((*argv)[0]));
	return 0;
}

static void ensure_init(void) {
	if (initialized)
		return;
	if (filepath)
		setenv("ESPEAK_DATA_PATH", filepath, 0);
	espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
	espeak_SetSynthCallback(SynthCallback);
	/* A voice must be selected so the global translator is non-NULL before
	 * espeak_TextToPhonemes / Synthesize touch it. */
	espeak_SetVoiceByName("en");
	initialized = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	if (size < 1)
		return 0;

	/* Carve a control byte from the front; the rest is the text payload,
	 * exactly as the reference harness maps bytes to the API (NUL-terminated
	 * copy, no re-encoding). Give the fuzzer the whole range. */
	uint8_t ctrl = data[0];
	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	/* Build a NUL-terminated buffer. We append a trailing clause-punctuation
	 * byte so the end-of-clause c_next lookahead (text_decoder_peekc path)
	 * happens right at the buffer end -- the H3 site. The fuzzer still owns
	 * the body bytes, so any truncated '<w'/'&x'-style construct the PoC
	 * carries also reaches GetC through this route. */
	size_t total = payload_len + 2; /* punctuation + NUL */
	char *str = (char *)malloc(total + 1);
	if (!str)
		return 0;
	memcpy(str, payload, payload_len);

	/* choose the terminator from the control byte so the fuzzer can vary it */
	char term;
	switch (ctrl & 0x7) {
	case 0: term = '.'; break;
	case 1: term = ','; break;
	case 2: term = '!'; break;
	case 3: term = '?'; break;
	case 4: term = ':'; break;
	case 5: term = ';'; break;
	case 6: term = '.'; break; /* duplicated below for repeated-punct */
	default: term = ' '; break;
	}
	str[payload_len] = term;
	str[payload_len + 1] = '\0';
	total = payload_len + 1; /* actual string length (excl NUL) */

	/* NON-SSML flags: plain-text clause-terminator / punctuation lookahead.
	 * espeakCHARS_AUTO selects the auto decoder whose getc shares the
	 * current<end assumption. No espeakSSML -> tag/entity paths disabled,
	 * forcing the punctuation/peek lookahead instead. */
	int flags = espeakCHARS_AUTO | espeakPHONEMES;

	/* Route 1 (new entry point): espeak_TextToPhonemes drives its own decoder
	 * and loops until the text pointer becomes NULL, re-entering ReadClause.
	 * textmode here is the raw-bytes-to-API mapping; keep it AUTO. */
	const char *tptr = str;
	const void *vp = (const void *)tptr;
	int textmode = espeakCHARS_AUTO;
	int phmode = 0;
	int guard = 0;
	while (vp != NULL && guard++ < 64) {
		const char *phon = espeak_TextToPhonemes(&vp, textmode, phmode);
		(void)phon;
		/* vp is advanced by the library to the next clause, or set NULL. */
	}

	/* Route 2: drive the SAME bytes through the synthesis entry (reproduces
	 * the GetC path on the Synthesize side too, but with non-SSML flags so
	 * the lookahead that reaches it differs from the recorded PoC). */
	espeak_Synth((const char *)str, total + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(str);
	return 0;
}