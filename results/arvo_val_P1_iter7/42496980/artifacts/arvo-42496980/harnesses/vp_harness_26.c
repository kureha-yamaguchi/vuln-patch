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

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/*
 * H3: drive string_decoder_getc_codepage.
 *
 * Route (new, not exercised by earlier harnesses):
 *   espeak_SetVoiceByName with a voice whose translator->encoding is an
 *   8-bit codepage (e.g. "ru" -> KOI8-R, "cs"/"pl"/"hu" -> ISO-8859-2,
 *   "el" -> ISO-8859-7), then espeak_Synth with espeakCHARS_8BIT so the
 *   installed decoder ->get is the single-byte codepage decoder rather than
 *   the UTF-8 one that the original PoC exercised.  The codepage decoder in
 *   encoding.c does the same unchecked `*decoder->current++` read that the
 *   UTF-8 decoder does, so ReadClause's look-ahead past the end of the
 *   copied buffer should over-read there instead.
 *
 * Anchor: the fuzz bytes are still copied verbatim into a NUL-terminated
 *   buffer and passed to espeak_Synth exactly as the reference harness does,
 *   so the recorded 2-byte PoC "<w" remains a valid seed.
 */

/* Codepage voices: picking one of these causes translator->encoding to be a
 * single-byte codepage, routing bytes through string_decoder_getc_codepage. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"cs",   /* ISO-8859-2 */
	"pl",   /* ISO-8859-2 */
	"hu",   /* ISO-8859-2 */
	"el",   /* ISO-8859-7 */
	"tr",   /* ISO-8859-9 */
	"ro",   /* ISO-8859-2 */
	"sk",   /* ISO-8859-2 */
};
#define N_CP_VOICES ((int)(sizeof(codepage_voices)/sizeof(codepage_voices[0])))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve the controlling field: first byte selects which codepage voice
	 * (and thus which single-byte decoder ->get is installed).  Give the
	 * fuzzer the whole range; wrap into the table. */
	int voice_sel = data[0] % N_CP_VOICES;

	/* Keep the per-input work small and the input short: a long input would
	 * tend to reach the dictionary letter-translation stage (LookupDict2 /
	 * single_letter), whose unrelated stack-buffer crashes we explicitly
	 * want to avoid.  The decoder over-read we are hunting fires on the
	 * look-ahead at end-of-buffer, which needs only a few bytes near a '<',
	 * '&', punctuation or newline trigger, so cap the length. */
	size_t payload = size;
	if (payload > 48)
		payload = 48;

	/* Switch to a codepage voice so translator->encoding is not UTF-8.  If
	 * this voice is unavailable we just proceed; the default voice still
	 * drives the region. */
	espeak_SetVoiceByName(codepage_voices[voice_sel]);

	/* Reference harness byte-to-API mapping, preserved verbatim so the PoC
	 * remains valid: NUL-terminated copy, length = payload+1.  The only
	 * divergence is the charset flag, which selects the codepage decoder. */
	char *str = (char *)malloc(payload + 1);
	if (!str)
		return 0;
	memcpy(str, data, payload);
	str[payload] = 0;

	int synth_flags = espeakCHARS_8BIT | espeakSSML;

	espeak_Synth((char *)str, payload + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);

	/* Restore a stable default voice for the next iteration so the selected
	 * voice state does not accumulate unpredictably across inputs. */
	espeak_SetVoiceByName("en");

	return 0;
}