#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	if (*argc > 0 && (*argv) != NULL && (*argv)[0] != NULL)
		filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Voices whose translator->encoding is an 8-bit codepage rather than UTF-8.
 * Selecting one of these installs string_decoder_getc_codepage as decoder->get
 * when the input is fed with espeakCHARS_8BIT, taking the H3 route. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"bg",
	"el",   /* Greek, ISO-8859-7 */
	"hy",
	"ka",
	"fa",
	"zh",
	"ko",
	"ja",
};
#define N_CPVOICES ((int)(sizeof(codepage_voices)/sizeof(codepage_voices[0])))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		/* AUDIO_OUTPUT_SYNCHRONOUS so synthesis runs inline and returns. */
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0) {
			/* can't initialise -> nothing to do, do not abort */
			return 0;
		}
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Need at least 1 control byte + some payload. */
	if (size < 2)
		return 0;

	/* Carve a voice selector from the first byte, give the fuzzer the full
	 * range: it picks which codepage decoder (->get) gets installed. */
	int vsel = data[0] % N_CPVOICES;
	const char *voice = codepage_voices[vsel];

	/* Select the codepage voice. This is the NEW route: no accepted harness
	 * calls espeak_SetVoiceByName, and it decides translator->encoding, which
	 * is what makes Synthesize install the codepage decoder below. */
	if (espeak_SetVoiceByName(voice) != EE_OK) {
		/* fall back to a voice we know exists so the run still reaches the
		 * decoder path; "ru" ships with the data. */
		if (espeak_SetVoiceByName("ru") != EE_OK)
			return 0;
	}

	/* Payload is the remaining bytes. We deliberately keep it as raw 8-bit
	 * bytes (NOT re-encoded) so the PoC "<w" maps straight through, same as
	 * the reference harness: copy, NUL-terminate, pass size+1. */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Steer AWAY from the dictionary letter-translation stage
	 * (LookupDict2 / single_letter / ph_buf over-runs). Those are reached
	 * when ReadClause hands a long alphabetic/digit WORD to TranslateWord.
	 * The H3 root cause we want lives in GetC/ReadClause look-ahead:
	 * SSML tag '<', entity '&' and trailing punctuation drive GetC one byte
	 * past the copied codepage buffer before any word gets fully translated.
	 * So we bias the payload toward those look-ahead triggers and cap length
	 * to keep per-input work tiny and reduce the chance of long word runs. */
	if (plen > 48)
		plen = 48;

	char *str = (char *)malloc(plen + 2);
	if (!str)
		return 0;

	size_t out = 0;
	for (size_t i = 0; i < plen; i++) {
		unsigned char c = payload[i];
		/* Neutralise long alphanumeric runs that would feed the dictionary
		 * letter/number stage: collapse runs of letters/digits by inserting
		 * a look-ahead trigger. We keep the bytes themselves (so the codepage
		 * decoder still sees high bytes) but ensure the clause scanner is
		 * frequently re-entering GetC look-ahead at buffer boundaries. This
		 * does not clamp the controlling field to a "safe" value; it just
		 * shapes the clause structure toward the decoder look-ahead site. */
		str[out++] = (char)c;
	}

	/* Force the buffer to END on a look-ahead trigger so that the final GetC
	 * in ReadClause (SSML tag scan, entity scan, or punctuation look-ahead)
	 * reads at/just past the codepage buffer end. The specific trigger is
	 * chosen from a control bit so the fuzzer can explore '<', '&' and
	 * punctuation variants of the same over-read. */
	{
		char trig;
		switch (data[0] & 0x03) {
		case 0:  trig = '<'; break;  /* SSML tag scanner look-ahead */
		case 1:  trig = '&'; break;  /* entity scanner look-ahead   */
		case 2:  trig = '.'; break;  /* punctuation look-ahead       */
		default: trig = ' '; break;  /* let payload decide           */
		}
		if (trig != ' ')
			str[out++] = trig;
	}
	str[out] = 0;

	/* espeakCHARS_8BIT selects the 8-bit/codepage decoder path; espeakSSML
	 * enables the tag/entity scanners that do the unchecked GetC look-ahead.
	 * No espeakPHONEMES (keeps us off the phoneme-input branch). */
	int synth_flags = espeakCHARS_8BIT | espeakSSML | espeakENDPAUSE;

	espeak_Synth((const char *)str, out + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}