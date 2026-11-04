#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0; /* keep going; do not stop synthesis */
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Pin a single voice for the whole process so no mid-run
		 * voice/translator switch happens -> avoids the unrelated
		 * SetTranslator2/DeleteTranslator use-after-free in the
		 * dictionary stage. */
		if (espeak_SetVoiceByName("en") != EE_OK)
			return 0;
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/*
	 * ANCHOR: drive the recorded PoC bytes through the 16-bit (UCS-2)
	 * decoder route (H6: text_decoder_decode_string_multibyte with the
	 * espeakCHARS_16BIT path).  Build a uint16-wide container in the
	 * harness: each fuzz byte becomes one 16-bit code unit, and we add a
	 * 0x0000 terminator so the decoder's `end` is derived from the 16-bit
	 * walk.  The fuzzer owns the bytes; we carve nothing out of them and
	 * clamp nothing.  A truncated SSML construct at the very end ("<w",
	 * "&a", repeated punctuation) then forces ReadClause's post-EOF
	 * GetC() into string_decoder_getc_* with current == end -> the
	 * unchecked *current read, now on a 16-bit buffer.
	 *
	 * This keeps the reference harness's byte-to-API mapping intact for
	 * the PoC: the same raw bytes reach the same ReadClause/GetC path,
	 * only through the 16BIT decoder rather than UTF-8.
	 */
	{
		size_t n = size;
		/* room for n code units + NUL terminator (2 bytes) */
		uint16_t *buf16 = (uint16_t *)malloc((n + 1) * sizeof(uint16_t));
		if (buf16) {
			for (size_t i = 0; i < n; i++)
				buf16[i] = (uint16_t)data[i];
			buf16[n] = 0;

			int flags = espeakCHARS_16BIT | espeakSSML | espeakPHONEMES;

			/* size here is the byte length of the 16-bit buffer
			 * including the terminator; the decoder re-derives end
			 * from the content in the 16BIT path. */
			espeak_Synth(buf16, (n + 1) * sizeof(uint16_t), 0,
			             POS_CHARACTER, 0, flags, NULL, NULL);
			free(buf16);
		}
	}

	/*
	 * EXPLORE: a genuinely different public entry point into the same
	 * region.  espeak_Key -> sync_espeak_Key -> Synthesize ->
	 * SpeakNextClause -> ReadClause -> GetC.  This route is NOT walked by
	 * any accepted harness (none call espeak_Key / sync_espeak_Key), and
	 * it reaches the same unchecked decoder getc contract through a
	 * different caller that wraps the key name and consumes it via
	 * ReadClause's lookahead.  sync_espeak_Key uses the default (UTF-8)
	 * multibyte decoder, so a key string ending mid-construct ("<w",
	 * "&a", trailing punctuation) again pushes GetC past end.
	 *
	 * We build a NUL-terminated key name from the fuzz bytes (stripping
	 * embedded NULs so strlen gives the full span the decoder end is
	 * derived from), keeping the same bytes-as-content mapping.
	 */
	{
		char *key = (char *)malloc(size + 1);
		if (key) {
			size_t k = 0;
			for (size_t i = 0; i < size; i++) {
				unsigned char c = data[i];
				if (c == 0)
					continue; /* key is NUL-terminated string */
				key[k++] = (char)c;
			}
			key[k] = 0;
			if (k > 0)
				espeak_Key(key);
			free(key);
		}
	}

	return 0;
}