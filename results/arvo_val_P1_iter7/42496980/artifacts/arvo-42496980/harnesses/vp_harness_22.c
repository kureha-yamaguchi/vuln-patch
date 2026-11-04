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
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

/* libFuzzer entry points */
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	/* Resolve the espeak-ng-data directory relative to the fuzzer binary so
	   espeak_Initialize does not call exit() on failure. */
	if (argc && *argc > 0 && argv && *argv && (*argv)[0]) {
		filepath = dirname(strdup((*argv)[0]));
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
	}
	return 0;
}

/* Voices whose translator->encoding is an 8-bit codepage (ISO-8859-x / KOI8-R),
   so that espeakCHARS_8BIT installs the codepage string decoder
   (string_decoder_getc_codepage) rather than the UTF-8 one. */
static const char *codepage_voices[] = {
	"ru",   /* Russian  - KOI8-R style codepage */
	"el",   /* Greek    - ISO-8859-7 */
	"pl",   /* Polish   - ISO-8859-2 */
	"tr",   /* Turkish  - ISO-8859-9 */
	"cs",   /* Czech    - ISO-8859-2 */
	"he",   /* Hebrew   - ISO-8859-8 */
	"hu",   /* Hungarian- ISO-8859-2 */
	"en",   /* fallback - ISO-8859-1 */
};
static const size_t n_codepage_voices =
	sizeof(codepage_voices) / sizeof(codepage_voices[0]);

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		/* AUDIO_OUTPUT_SYNCHRONOUS keeps everything on this thread so the
		   decoder over-read happens inline and ASan attributes it here. */
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, filepath, 0) <= 0)
			return 0; /* no data dir: cannot drive the region, bail quietly */
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Need at least one control byte plus some payload. */
	if (size < 1)
		return 0;

	/* Carve the controlling field: first byte selects the codepage voice,
	   giving libFuzzer the whole range to pick which 8-bit decoder is
	   installed. The rest is the text payload. */
	uint8_t vsel = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	const char *voice = codepage_voices[vsel % n_codepage_voices];

	/* Keep clauses small so execution stays in the SSML tag/entity scanner
	   and decoder look-ahead region (the unchecked current<end reads),
	   rather than drifting into the dictionary letter-translation stage. */
	if (plen > 96)
		plen = 96;

	/* Same bytes->string mapping as the reference harness: a NUL-terminated
	   byte copy, no re-encoding, no length prefix. */
	char *str = (char *)malloc(plen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, plen);
	str[plen] = '\0';

	/* Select an 8-bit-codepage voice so translator->encoding is not UTF-8.
	   If it fails to load, fall back to the default so we still drive the
	   region (en -> ISO-8859-1 is also an 8-bit codepage). */
	if (espeak_SetVoiceByName(voice) != EE_OK)
		espeak_SetVoiceByName("en");

	/* espeakCHARS_8BIT forces the codepage string decoder to be installed
	   over our buffer; espeakSSML enables the '<'/'&' look-ahead scanners
	   in ReadClause that over-read past end. Do NOT enable espeakPHONEMES
	   via dictionary-heavy word paths beyond what's needed. */
	int synth_flags = espeakCHARS_8BIT | espeakSSML;

	/* ---- NEW ROUTE: espeak_TextToPhonemes ----
	   This entry point installs its own decoder over the caller's string and
	   repeatedly calls ReadClause/TranslateClause, advancing *textptr itself
	   rather than via Synthesize's loop. It reaches GetC ->
	   text_decoder_getc -> string_decoder_getc_codepage along a path no
	   accepted harness exercises. Drive the whole input through it first. */
	{
		const void *tptr = (const void *)str;
		/* Loop until the text pointer is consumed (NULL) or we bound it,
		   so multi-clause look-ahead at EOF is exercised. */
		int guard = 0;
		while (tptr != NULL && guard++ < 8) {
			const char *phon = espeak_TextToPhonemes(
				&tptr, synth_flags, espeakPHONEMES_IPA);
			(void)phon;
		}
	}

	/* ---- Anchor: reproduce the original look-ahead over-read route ----
	   Re-run the same bytes through the full synthesis path so that on the
	   FIXED build the whole harness runs and the fuzzer keeps exploring the
	   codepage decoder region. espeak_Synth drives
	   Synthesize -> SpeakNextClause -> TranslateClause -> ReadClause -> GetC
	   -> text_decoder_getc -> string_decoder_getc_codepage. */
	espeak_Synth((const char *)str, plen + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}