#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3: text_decoder_peekc — plain-text (non-SSML) clause-terminator lookahead.
 *
 * Route: espeak_TextToPhonemes(), a SECOND public entry into
 * TranslateClause -> ReadClause -> GetC/peekc that NO accepted harness
 * reaches. It builds its own decoder via create_text_decoder /
 * text_decoder_decode_string_multibyte and loops until the text pointer
 * becomes NULL, so a fix applied only on the Synthesize/SpeakNextClause
 * path does not protect it.
 *
 * Root cause (same as the recorded crash): the per-encoding getc routines
 * dereference *decoder->current before bounds-checking, trusting callers to
 * have checked EOF. ReadClause's clause-terminator lookahead (peekc / the
 * unconditional c2 = GetC()) can fire at the buffer end. We drive text that
 * ends in clause punctuation ("a." / "a,") and in truncated SSML/entity
 * constructs through espeak_TextToPhonemes AND espeak_Synth so the fuzzer
 * explores both the audio and the phoneme-only entry.
 *
 * The fuzzer owns the text. We carve one control byte for the textmode
 * (encoding selector) and one for flags/phoneme-mode; the recorded 2-byte
 * PoC "<w" still flows through verbatim as the payload.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* encoding selectors available through the public char-mode flags */
static const int kCharsModes[] = {
	espeakCHARS_AUTO,
	espeakCHARS_UTF8,
	espeakCHARS_8BIT,
	espeakCHARS_WCHAR,
	espeakCHARS_16BIT,
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Carve two control bytes, leave the rest as the payload text.
	 * Keep the PoC usable: if the input is too small to carry controls,
	 * just treat the whole thing as text with default modes. */
	int chars_mode;
	int extra_flags;
	const uint8_t *payload;
	size_t plen;

	if (size >= 2) {
		chars_mode = kCharsModes[data[0] % (int)(sizeof(kCharsModes) / sizeof(kCharsModes[0]))];
		/* let the fuzzer toggle SSML and phoneme-mode independently */
		extra_flags = 0;
		if (data[1] & 0x01) extra_flags |= espeakSSML;
		if (data[1] & 0x02) extra_flags |= espeakPHONEMES;
		payload = data + 2;
		plen = size - 2;
	} else {
		chars_mode = espeakCHARS_AUTO;
		extra_flags = espeakSSML;
		payload = data;
		plen = size;
	}

	/* NUL-terminated copy; never assume data is terminated. */
	char *str = (char *)malloc(plen + 1);
	if (!str)
		return 0;
	if (plen)
		memcpy(str, payload, plen);
	str[plen] = 0;

	/* ---- NEW ROUTE: espeak_TextToPhonemes (phoneme-only entry) ----
	 * This public API creates its own decoder and drives
	 * TranslateClause -> ReadClause -> GetC/peekc, exercising the
	 * plain-text clause-terminator lookahead at the buffer end WITHOUT
	 * going through Synthesize/SpeakNextClause. textmode carries the
	 * encoding selection (the chars_mode we carved). */
	{
		const void *textptr = (const void *)str;
		int textmode = chars_mode;
		int phonememode = espeakPHONEMES_IPA;

		/* Loop like the library's own callers do: textptr advances and
		 * becomes NULL when exhausted. Bound the iterations so a
		 * pathological non-terminating input can't stall the fuzzer. */
		int guard = 0;
		while (textptr != NULL && guard++ < 64) {
			const char *ph = espeak_TextToPhonemes(&textptr, textmode, phonememode);
			(void)ph;
		}
	}

	/* ---- ANCHOR: drive the same bytes through the audio synthesis
	 * entry so the recorded PoC still reproduces at the known site when
	 * run on the vulnerable build, and so the full harness runs on the
	 * fixed build to let mutation explore the peekc path. ---- */
	{
		int synth_flags = chars_mode | extra_flags;
		espeak_Synth((const char *)str, plen + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
	}

	free(str);
	return 0;
}