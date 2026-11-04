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

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	if (argc && argv && *argc > 0 && (*argv)[0])
		filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* 8-bit codepage voices: their translator->encoding is an ISO-8859-x / KOI8-R
 * codepage, so espeakCHARS_8BIT installs string_decoder_getc_codepage (H3). */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"cs",   /* ISO-8859-2 */
	"hu",   /* ISO-8859-2 */
	"el",   /* ISO-8859-7 */
	"tr",   /* ISO-8859-9 */
	"pl",   /* ISO-8859-2 */
	"ro",   /* ISO-8859-2 */
	"sk",   /* ISO-8859-2 */
};
static const int n_codepage_voices =
	(int)(sizeof(codepage_voices) / sizeof(codepage_voices[0]));

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Need at least one control byte for voice selection + some payload. */
	if (size < 1)
		return 0;

	/* Carve the controlling field: first byte selects an 8-bit codepage voice.
	 * Give the fuzzer the whole range; map onto the table. */
	unsigned int sel = data[0];
	const char *voice = codepage_voices[sel % n_codepage_voices];

	/* Keep the payload short to stay in the SSML tag/entity look-ahead path
	 * (end-of-buffer GetC over-read in the codepage decoder), rather than
	 * driving long words into the dictionary/letter-translation stage that
	 * owns the unrelated LookupDict2 crashes. */
	size_t payload_len = size - 1;
	if (payload_len > 24)
		payload_len = 24;
	const uint8_t *payload = data + 1;

	/* Install an 8-bit codepage voice so translator->encoding selects the
	 * codepage decoder. If it fails, fall back to a safe known voice so the
	 * decoder route still runs. */
	if (espeak_ng_SetVoiceByName(voice) != ENS_OK) {
		if (espeak_ng_SetVoiceByName("en") != ENS_OK)
			return 0;
	}

	/* Build the buffer as a NUL-terminated byte copy of the payload, exactly
	 * as the reference harness turns bytes into the API string (no re-encode,
	 * no length prefix). The PoC "<w" lands here as payload bytes. */
	char *str = malloc(payload_len + 1);
	if (!str)
		return 0;
	memcpy(str, payload, payload_len);
	str[payload_len] = 0;

	/* Route-in #1 (NEW): espeak_TextToPhonemes. This installs its own decoder
	 * over the caller's string and calls ReadClause -> GetC repeatedly, with
	 * end-of-text driven by the textptr update rather than Synthesize's loop.
	 * espeakCHARS_8BIT selects the codepage ->get for H3.
	 * The SSML flag in textmode drives the '<'/'&' look-ahead past end. */
	{
		const void *tp = (const void *) str;
		int textmode = espeakCHARS_8BIT | espeakSSML;
		int phmode = 0; /* plain phoneme output */
		/* Drain all clauses so every ReadClause look-ahead runs. */
		int guard = 0;
		while (tp != NULL && *((const char *) tp) != 0 && guard++ < 64) {
			const char *ph = espeak_TextToPhonemes(&tp, textmode, phmode);
			(void) ph;
			if (tp == NULL)
				break;
		}
	}

	free(str);
	return 0;
}