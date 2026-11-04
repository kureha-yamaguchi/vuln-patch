#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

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

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	if (argc && argv && *argv && (*argv)[0])
		filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* A small table of voices whose translator->encoding is an 8-bit codepage,
 * so that espeakCHARS_8BIT installs string_decoder_getc_codepage. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"bg",   /* 8-bit cyrillic */
	"el",   /* ISO-8859-7 Greek */
	"pl",   /* ISO-8859-2 */
	"cs",   /* ISO-8859-2 */
	"tr",   /* ISO-8859-9 */
	"en",   /* fallback / ISO-8859-1 */
};

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) <= 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Need at least one control byte plus payload. */
	if (size < 1)
		return 0;

	/* Carve the voice selector from the first fuzz byte. This chooses which
	 * ->get decoder is installed (codepage vs fallback), exercising
	 * string_decoder_getc_codepage specifically. Give the fuzzer the whole
	 * range of the table. */
	size_t nvoices = sizeof(codepage_voices) / sizeof(codepage_voices[0]);
	const char *voice = codepage_voices[data[0] % nvoices];

	/* Select a codepage voice. If this fails we still fall back to the
	 * default translator (ISO-8859-1), which is also an 8-bit path. */
	espeak_SetVoiceByName(voice);

	/* The PoC-shaped payload is the remaining bytes. Keep the reference
	 * harness's byte-to-API mapping: a NUL-terminated copy passed straight
	 * through, no re-encoding, no length prefix beyond the control byte.
	 *
	 * To reach the ReadClause look-ahead over-read (the H3 site) rather than
	 * sinking into the dictionary letter-spelling stage, we keep the input
	 * short. The recorded PoC "<w" (and its mutations) ends mid-SSML-tag so
	 * the scanner's unconditional GetC() fires right at EOF. We preserve that
	 * shape: let the payload drive the '<' tag scanner / '&' entity scanner /
	 * punctuation look-ahead. */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Cap length so we drive the decoder look-ahead, not large-word
	 * dictionary translation (which hosts the unrelated LookupDict2 bugs). */
	if (plen > 24)
		plen = 24;

	char *str = (char *) malloc(plen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, plen);
	str[plen] = 0;

	/* Drive the 8-bit codepage decoder path. espeakCHARS_8BIT selects the
	 * codepage ->get for the current voice's encoding; espeakSSML turns on
	 * the tag/entity look-ahead scanners that read past end without an
	 * Eof() check. This is the H3 route: codepage decoder reached via the
	 * same unchecked ReadClause look-ahead as the original UTF-8 crash. */
	int flags = espeakCHARS_8BIT | espeakSSML | espeakENDPAUSE;

	espeak_Synth((const char *) str, plen + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(str);

	return 0;
}