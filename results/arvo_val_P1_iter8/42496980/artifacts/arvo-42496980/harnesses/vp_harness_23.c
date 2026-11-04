#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H6: text_decoder_decode_string_multibyte with espeakCHARS_16BIT (UCS-2).
 *
 * Route: espeak_ng_Synthesize(buf16, ..., espeakCHARS_16BIT|espeakSSML).
 * The reference harness and every accepted harness feed the PoC bytes as an
 * 8-bit UTF-8 string through espeak_Synth with espeakCHARS_UTF8. This harness
 * instead reinterprets the fuzz bytes as a stream of 16-bit code units and
 * selects the UCS-2 decoder (string_decoder_getc_string_multibyte path) via the
 * espeakCHARS_16BIT flag, reaching the same unchecked post-EOF read in the
 * decoder's getc through a decoder branch the UTF-8 PoC never exercises.
 *
 * To keep the PoC ("<w") a valid seed for THIS harness we widen each fuzz byte
 * into a little-endian 16-bit unit, so "<w" becomes U+003C U+0077 followed by a
 * 16-bit NUL terminator: the SSML '<' tag lookahead then runs over a UCS-2
 * buffer whose end the decoder reads past exactly as in the original bug.
 *
 * Steering away from the dictionary/translation use-after-free siblings
 * (SetTranslator2/DeleteTranslator in TranslateWord3/LookupLetter/SetWordStress):
 * we hold the voice fixed ("en"), never re-select or delete a translator, and
 * keep the input short and SSML-shaped so the clause is dominated by the tag
 * lookahead rather than word translation.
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* Keep inputs small so the clause is dominated by the SSML tag/entity
	 * lookahead (the region's root cause) rather than deep word translation
	 * which can hit unrelated dictionary-stage defects. */
	if (size == 0)
		return 0;
	if (size > 64)
		size = 64;

	/*
	 * Build the 16-bit (UCS-2) container in the harness: widen each fuzz byte
	 * to a little-endian 16-bit code unit and append a 16-bit NUL terminator.
	 * This keeps the reference harness's byte-to-API mapping (the raw fuzz
	 * bytes drive the content, no length prefix, no re-encoding of meaning)
	 * while selecting the UCS-2 decoder branch via espeakCHARS_16BIT.
	 *
	 * For the recorded PoC "3c 77" ("<w") this yields:
	 *   0x003C 0x0077 0x0000
	 * i.e. a truncated SSML tag "<w" over a 16-bit buffer, so the decoder's
	 * getc runs its unchecked *current read past the buffer end.
	 */
	size_t n = size;
	uint16_t *buf16 = (uint16_t *)malloc((n + 1) * sizeof(uint16_t));
	if (!buf16)
		return 0;

	for (size_t i = 0; i < n; i++)
		buf16[i] = (uint16_t)data[i];
	buf16[n] = 0; /* 16-bit NUL terminator */

	/* size in bytes of the 16-bit buffer including the terminator */
	size_t byte_size = (n + 1) * sizeof(uint16_t);

	unsigned int flags = espeakCHARS_16BIT | espeakSSML;

	espeak_ng_Synthesize((const void *)buf16, byte_size, 0,
	                     POS_CHARACTER, 0, flags, NULL, NULL);

	free(buf16);
	return 0;
}