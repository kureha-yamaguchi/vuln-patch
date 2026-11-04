#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/* See http://llvm.org/docs/LibFuzzer.html */
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/*
 * H3: string_decoder_getc_codepage.
 *
 * Route: select a voice whose translator->encoding is an 8-bit codepage
 * (KOI8-R / ISO-8859-x), then feed the bytes with espeakCHARS_8BIT so that
 * the codepage decoder (string_decoder_getc_codepage) is installed as
 * decoder->get. ReadClause / GetC then look ahead past the end of the copied
 * input buffer (unchecked *decoder->current++), the same unchecked read the
 * UTF-8 path has in the recorded PoC, but on a different ->get implementation.
 *
 * New route for this set:
 *   - espeak_TextToPhonemes (public entry point not used by any accepted
 *     harness) installs its own decoder over the caller's string and drives
 *     ReadClause/TranslateClause without the audio synthesis loop. This both
 *     reaches the decoder/GetC region through a different caller chain and
 *     keeps us out of the audio/dictionary-spelling stages that have been
 *     producing unrelated LookupDict2 stack-buffer-overflows.
 *   - also uses espeak_SetVoiceByName to pick a codepage voice, which picks
 *     the codepage ->get on the subsequent decode.
 *
 * The PoC byte-to-API mapping is preserved: a NUL-terminated byte copy of
 * (data,size) is passed to the API, no length prefix, no re-encoding.
 */

/* Voices whose translator encoding selects an 8-bit codepage decoder. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"zh",   /* GBK / big codepage fallback */
	"el",   /* ISO-8859-7 */
	"pl",   /* ISO-8859-2 */
	"en",   /* default / ISO-8859-1 fallback */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the controlling field: first byte selects the codepage voice,
	   so the fuzzer gets the full range of encodings behind the decoder. */
	unsigned sel = data[0] % (sizeof(codepage_voices) / sizeof(codepage_voices[0]));

	/* Use the ENTIRE input (including the selector byte) as text so that the
	   recorded 2-byte PoC "<w" maps straight into the API the same way the
	   reference harness feeds it. No prefix is consumed from the payload. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* Select a voice whose encoding drives the codepage decoder. */
	espeak_SetVoiceByName(codepage_voices[sel]);

	/* ---- NEW ROUTE first: espeak_TextToPhonemes ---------------------- *
	 * textmode = espeakCHARS_8BIT | espeakSSML installs the codepage
	 * ->get and enables the SSML '<'/'&' look-ahead scanners that make
	 * ReadClause call GetC past the clause's last byte. phonememode kept
	 * minimal (IPA off, no separators) so we drive the decoder/ReadClause
	 * region and return before the audio synthesis loop.                 */
	{
		const void *tptr = (const void *)str;
		int textmode = espeakCHARS_8BIT | espeakSSML;
		int phonememode = 0; /* plain ASCII phoneme names, no stress marks */
		/* Loop like the real callers do: espeak_TextToPhonemes advances
		   textptr clause by clause; the end-of-text state here is driven by
		   the textptr update, a different EOF path than Synthesize's loop. */
		int guard = 0;
		while (tptr != NULL && *(const char *)tptr != 0 && guard < 64) {
			espeak_TextToPhonemes(&tptr, textmode, phonememode);
			guard++;
		}
	}

	/* ---- ANCHOR: the reference-harness synthesis route --------------- *
	 * Drive the same bytes through espeak_Synth with the codepage decoder
	 * (espeakCHARS_8BIT) and SSML enabled, reproducing the look-ahead
	 * over-read via GetC on the codepage ->get. espeakPHONEMES keeps the
	 * output on the phoneme path rather than the audio/dictionary-spelling
	 * digit path that produced unrelated LookupDict2 crashes.            */
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             espeakCHARS_8BIT | espeakSSML | espeakPHONEMES,
	             NULL, NULL);

	free(str);
	return 0;
}