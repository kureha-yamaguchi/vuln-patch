#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3: string_decoder_getc_codepage
 *
 * Root cause under test: the string decoders in encoding.c dereference
 * decoder->current without checking current < end, relying on callers
 * (ReadClause/GetC look-ahead) to have checked Eof() first. The PoC hit the
 * UTF-8 decoder. Here we install the 8-bit codepage decoder instead, by
 *   (a) selecting a voice whose translator->encoding is a single-byte
 *       codepage (ISO-8859-x / KOI8-R), and
 *   (b) feeding the text with espeakCHARS_8BIT so string_decoder_getc_codepage
 *       is the ->get installed over the copied buffer.
 * Then the same ReadClause look-ahead at end-of-text (SSML tag/entity scan,
 * post-loop c2 = GetC()) drives the codepage decoder one byte past end.
 *
 * This opens a new route that no accepted harness uses:
 *   espeak_SetVoiceByName (codepage voice) + espeakCHARS_8BIT decoder path.
 *
 * We deliberately steer AWAY from the unrelated dictionary/letter-translation
 * crashes (LookupDict2 / single_letter / ph_buf): those are reached when the
 * clause contains isolated letters that need per-letter dictionary spelling.
 * To stay in the encoding.c decoder region we bias the payload toward SSML
 * punctuation / tag / entity triggers (which exercise ReadClause's GetC
 * look-ahead) rather than long runs of pronounceable letters, and we keep the
 * input short so the clause ends while the decoder is right at its boundary.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Voices whose translator->encoding is a single-byte codepage, so the
 * espeakCHARS_8BIT path installs string_decoder_getc_codepage. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"pl",   /* ISO-8859-2 */
	"cs",   /* ISO-8859-2 */
	"el",   /* ISO-8859-7 */
	"tr",   /* ISO-8859-9 */
	"en",   /* fallback ISO-8859-1 */
};
#define N_CP_VOICES (int)(sizeof(codepage_voices)/sizeof(codepage_voices[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* First byte selects the codepage voice (give the fuzzer the whole
	 * range; mod into the table). This is the new route: a non-UTF-8
	 * translator->encoding so the 8-bit codepage decoder is installed. */
	int voice_sel = data[0] % N_CP_VOICES;
	espeak_SetVoiceByName(codepage_voices[voice_sel]);

	/* Payload = remaining bytes, passed to the API exactly as the reference
	 * harness does: raw bytes, NUL-terminated, no re-encoding. This keeps the
	 * recorded "<w" PoC valid as a seed (it lands in the SSML tag scanner). */
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	char *str = malloc(plen + 1);
	if (!str)
		return 0;
	memcpy(str, payload, plen);
	str[plen] = 0;

	/* espeakCHARS_8BIT selects the single-byte codepage decoder ->get.
	 * espeakSSML enables the '<' tag and '&' entity look-ahead scanners that
	 * call GetC() several times in a row without an Eof() check -- the same
	 * unchecked current++ read, now on the codepage decoder. */
	int synth_flags = espeakCHARS_8BIT | espeakSSML | espeakENDPAUSE;

	espeak_Synth((char *)str, plen + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}