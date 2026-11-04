#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3 harness: string_decoder_getc_codepage
 *
 * Root cause under analysis: the string decoders in encoding.c dereference
 * decoder->current without checking current < end, relying on callers to have
 * checked text_decoder_eof() before every read. ReadClause and its helpers call
 * GetC() repeatedly (SSML tag/entity look-ahead, post-loop reads) with no Eof()
 * check, so a short input drives GetC -> decoder->get one byte past the copied
 * buffer.
 *
 * The recorded PoC and the accepted wchar harness took the UTF-8 / wchar
 * decoders. This harness opens a DIFFERENT route: it selects an 8-bit codepage
 * voice (translator->encoding becomes an ISO-8859-x / KOI8 codepage) and drives
 * synthesis with espeakCHARS_8BIT so that decoder->get is
 * string_decoder_getc_codepage. The same unchecked look-ahead over-read then
 * happens on the codepage path, which a fix that only guards the UTF-8 / char*
 * copy path would miss.
 *
 * NEW ROUTE vs. accepted set:
 *   - calls espeak_ng_SetVoiceByName (not in the "already call" list) to force a
 *     non-UTF-8 voice encoding before the anchored espeak_Synth call;
 *   - drives bytes through the codepage decoder (string_decoder_getc_codepage),
 *     a region function not yet exercised, instead of the UTF-8/wchar decoders.
 *
 * We deliberately steer away from the known-unrelated LookupDict2 / single_letter
 * dictionary stack-overflow: that is reached through dictionary letter-translation
 * of real alphabetic words. We bias the SSML/entity/tag look-ahead paths (which
 * exercise GetC at end-of-buffer) and keep the payload dominated by tag/entity
 * punctuation rather than plain alphabetic words, and bound the input length so
 * the fuzzer stays in the decoder look-ahead region.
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

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Voices whose translator->encoding is an 8-bit codepage (not UTF-8). */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"el",   /* ISO-8859-7 */
	"pl",   /* ISO-8859-2 */
	"tr",   /* ISO-8859-9 */
	"fa",   /* codepage voice */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Need at least one control byte for voice selection. */
	if (size < 1)
		return 0;

	/* Bound length: keep the fuzzer inside the decoder look-ahead region and
	 * away from long alphabetic words that feed the dictionary/letter stage. */
	if (size > 96)
		return 0;

	/* Carve the controlling field: voice selector from the first byte.
	 * Give the fuzzer the whole range of the table. */
	uint8_t vsel = data[0];
	const char *voice = codepage_voices[vsel % (sizeof(codepage_voices) / sizeof(codepage_voices[0]))];

	/* Select a codepage voice so decoder->get becomes string_decoder_getc_codepage.
	 * If the voice fails to load the library keeps the previous translator; that
	 * is fine, the next successful selection installs it. */
	espeak_ng_SetVoiceByName(voice);

	/* Payload is the remainder of the fuzz input, used verbatim (same bytes->API
	 * mapping as the reference harness: NUL-terminated raw byte copy, length+1). */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	char *str = malloc(plen + 1);
	if (!str)
		return 0;
	if (plen)
		memcpy(str, payload, plen);
	str[plen] = 0;

	/* espeakCHARS_8BIT selects the codepage decoder path; espeakSSML enables the
	 * '<' tag and '&' entity look-ahead scanners that call GetC() past end.
	 * Deliberately NOT setting espeakPHONEMES, to avoid steering into the
	 * dictionary/letter translation stage any more than necessary. */
	int synth_flags = espeakCHARS_8BIT | espeakSSML;

	espeak_Synth((char *) str, plen + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}