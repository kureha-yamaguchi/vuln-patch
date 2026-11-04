#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * Harness H3: string_decoder_getc_codepage.
 *
 * Root cause under study: the string decoders in encoding.c dereference
 * decoder->current without first checking current < end; ReadClause/GetC do
 * repeated look-ahead reads without an Eof() check.  H3 targets the 8-bit
 * codepage decoder (installed when espeakCHARS_8BIT is used with a voice whose
 * translator->encoding is a single-byte codepage), which does the same
 * unchecked *decoder->current++ read.
 *
 * Route NOT taken by earlier harnesses: espeak_TextToPhonemes.  This public
 * entry point installs its own decoder over the caller's string and runs the
 * same ReadClause/GetC look-ahead loop, but its end-of-text state is driven by
 * the textptr update rather than Synthesize's loop, so the over-read is reached
 * through a distinct entry path.  We drive the fuzz bytes through
 * espeak_TextToPhonemes FIRST (the new route), then, if there is room, through
 * espeak_Synth with espeakCHARS_8BIT + espeakSSML to exercise the codepage
 * decoder behind ReadClause.
 *
 * Steering away from the unrelated LookupDict2 / single_letter dictionary
 * crashes: those are reached via per-character letter spelling
 * (SpeakIndividualLetters) which fires heavily on long alphabetic inputs. We
 * keep the input SHORT, which is exactly what the decoder over-read needs (last
 * byte adjacent to a '<' / '&' / codepage look-ahead) while greatly reducing
 * the chance of driving the deep word/letter translation path.
 */

static int initialized = 0;
extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

static char *g_filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	g_filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Codepage / 8-bit voices: selecting one makes translator->encoding a
 * single-byte codepage so espeakCHARS_8BIT installs the codepage decoder. */
static const char *kVoices[] = {
	"en",   /* default ISO-8859-1 */
	"ru",   /* KOI8-R */
	"el",   /* ISO-8859-7 */
	"pl",   /* ISO-8859-2 */
	"tr",   /* ISO-8859-9 */
};
static const int kNumVoices = (int)(sizeof(kVoices) / sizeof(kVoices[0]));

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (g_filepath)
			setenv("ESPEAK_DATA_PATH", g_filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Keep inputs short to stay in the decoder look-ahead region and out of
	 * the deep letter-spelling dictionary path. */
	if (size > 64)
		size = 64;

	/* Carve the controlling field: voice selection (which chooses the
	 * codepage decoder) from the first byte.  Give the fuzzer the whole
	 * range; just map it into the table. */
	unsigned sel = (unsigned)data[0] % (unsigned)kNumVoices;

	/* Select a codepage voice so translator->encoding is a single-byte
	 * codepage. */
	espeak_SetVoiceByName(kVoices[sel]);

	/* Payload = remaining bytes after the selector byte.  Copy into a
	 * NUL-terminated buffer; pass (buf, len+1) exactly as the reference
	 * harness does so the recorded PoC maps straight through. */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	char *str = (char *)malloc(plen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, plen);
	str[plen] = 0;

	/* ---- New route first: espeak_TextToPhonemes drives ReadClause/GetC
	 * through the codepage decoder via a different entry point. ---- */
	{
		const void *tp = (const void *)str;
		int textmode = espeakCHARS_8BIT | espeakSSML;
		/* phonememode: 0 = plain phoneme string */
		espeak_TextToPhonemes(&tp, textmode, 0);
	}

	/* ---- Anchor: the same bytes through espeak_Synth with the codepage
	 * decoder installed (espeakCHARS_8BIT) and SSML tag/entity scanners
	 * enabled.  This drives the look-ahead GetC past end on the codepage
	 * decoder. ---- */
	{
		int synth_flags = espeakCHARS_8BIT | espeakSSML;
		espeak_Synth((const char *)str, plen + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
	}

	free(str);
	return 0;
}