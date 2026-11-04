#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * H6: UCS-2 / 16-bit input route into the unchecked decoder.
	 *
	 * The reference harness feeds (str, size+1) with str = data + NUL.
	 * We keep that EXACT byte-to-API mapping so the recorded 2-byte PoC
	 * "<w" still reaches string_decoder_getc at the end of the buffer.
	 *
	 * The difference: we select the 16-bit decoder
	 * (text_decoder_decode_string_multibyte with espeakCHARS_16BIT),
	 * so a truncated SSML tail at the end of the 16-bit buffer drives the
	 * post-EOF GetC past the end through the 2-byte-per-char decoder path.
	 *
	 * We deliberately keep the output work minimal and steer away from the
	 * dictionary/translation teardown (SetTranslator2 / DeleteTranslator)
	 * that produces the unrelated use-after-free bugs: no voice switching,
	 * no repeated SetVoice, a single clause.
	 */

	/* Build the 16-bit container: each fuzz byte becomes a 16-bit code unit,
	 * terminated by a 16-bit 0x0000. The fuzzer owns the bytes; we splice
	 * them unchanged into the 16-bit units so a truncated "<w" at the tail
	 * lands exactly at the decoder's end pointer. */
	size_t n = size;
	if (n > 4096) n = 4096;

	uint16_t *buf16 = (uint16_t *)malloc((n + 1) * sizeof(uint16_t));
	if (buf16) {
		for (size_t i = 0; i < n; i++)
			buf16[i] = (uint16_t)data[i];
		buf16[n] = 0;

		int flags16 = espeakCHARS_16BIT | espeakSSML | espeakPHONEMES;
		espeak_Synth((const char *)buf16, (n + 1) * sizeof(uint16_t),
		             0, POS_CHARACTER, 0, flags16, NULL, NULL);
		free(buf16);
	}

	/*
	 * NEW ROUTE: espeak_Char -> sync_espeak_Char -> Synthesize ->
	 * SpeakNextClause -> TranslateClause -> ReadClause -> GetC ->
	 * text_decoder_getc.  No accepted harness calls espeak_Char, and it
	 * builds its own key/char text that is fed through the same decoder,
	 * reaching GetC at the buffer end via a different public entry point
	 * and a different flag/length regime than espeak_Synth.
	 */
	if (size >= 1) {
		/* carve a codepoint from the fuzz bytes; give the fuzzer the full
		 * range of the low 16 bits so the char decoder/arithmetic varies. */
		wchar_t ch = (wchar_t)((size >= 2)
		              ? ((uint32_t)data[0] | ((uint32_t)data[1] << 8))
		              : (uint32_t)data[0]);
		espeak_Char(ch);
	}

	return 0;
}