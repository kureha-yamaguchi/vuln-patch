#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

/* 8-bit codepage voices: these select translator->encoding != UTF-8,
 * so text_decoder_decode_string_multibyte installs the codepage decoder
 * (string_decoder_getc_codepage), whose *decoder->current++ read has no
 * current<end guard -- the H3 sibling of the UTF-8 over-read. */
static const char *voices_8bit[] = {
	"ru",   /* KOI8-R */
	"bg",
	"fa",
	"ko",
	"hy",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		/* Initialise using the data path discovered via argv[0] dir.
		 * LLVMFuzzerInitialize is not guaranteed here, so initialise
		 * the library directly; espeak_ng_* lets us control failure
		 * instead of exit(). */
		espeak_ng_InitializePath(NULL);
		espeak_ng_ERROR_CONTEXT ctx = NULL;
		espeak_ng_STATUS st = espeak_ng_Initialize(&ctx);
		if (st != ENS_OK) {
			/* Can't proceed without data; do not abort the fuzzer. */
			return 0;
		}
		espeak_ng_InitializeOutput(ENOUTPUT_MODE_SYNCHRONOUS, 0, NULL);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve a voice selector from the first byte; give the fuzzer the
	 * whole table range so it can switch codepages. */
	unsigned sel = data[0] % (sizeof(voices_8bit) / sizeof(voices_8bit[0]));
	const char *voice = voices_8bit[sel];

	/* Select an 8-bit codepage voice. If it is unavailable, bail out
	 * cleanly rather than driving the default UTF-8 path. */
	if (espeak_ng_SetVoiceByName(voice) != ENS_OK)
		return 0;

	/* Keep the payload small so the clause reader exercises the
	 * decoder look-ahead at end-of-buffer (the ReadClause SSML tag /
	 * entity / punctuation look-ahead that reads one past end) rather
	 * than falling deep into the dictionary word/letter-spelling stage.
	 * Short tag/entity-shaped inputs keep execution in the
	 * encoding.c decoder + ReadClause region. */
	size_t payload = size - 1;
	if (payload > 24)
		payload = 24;

	char *str = (char *)malloc(payload + 1);
	if (!str)
		return 0;
	memcpy(str, data + 1, payload);
	str[payload] = 0;

	/* Flags: 8-bit chars + SSML so the tag/entity scanners run and
	 * issue the unchecked look-ahead GetC() at the clause tail; through
	 * the codepage decoder this hits string_decoder_getc_codepage's
	 * *current++ past end. */
	int flags = espeakCHARS_8BIT | espeakSSML;

	/* ROUTE: espeak_TextToPhonemes -- a public entry point not used by
	 * the accepted harnesses. It installs its own decoder over the
	 * caller's string and calls ReadClause/TranslateClause repeatedly,
	 * driving the same decoder region through a different driver than
	 * Synthesize. This opens a new route into GetC/text_decoder_getc
	 * and the codepage decoder's unchecked end-of-buffer read. */
	const void *textptr = (const void *)str;
	int phonememode = 0; /* plain ascii phoneme output */

	/* Drain all clauses; textptr advances until NULL. */
	int guard = 0;
	while (textptr != NULL && guard < 64) {
		const char *phon = espeak_TextToPhonemes(&textptr, flags, phonememode);
		(void)phon;
		guard++;
	}

	free(str);
	return 0;
}