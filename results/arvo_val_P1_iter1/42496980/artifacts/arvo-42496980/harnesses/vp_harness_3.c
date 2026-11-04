#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <wchar.h>

#include <espeak-ng/espeak_ng.h>

/*
 * Sibling-bug harness for the UTF-8 decoder heap-buffer-overflow originally
 * reported at string_decoder_getc_utf_8 (encoding.c:539), reached through
 * ReadClause -> GetC -> text_decoder_getc.
 *
 * ROOT CAUSE (as observable from the crash frames): the UTF-8 state machine
 * reads a lead byte with `*decoder->current++` and, for multibyte sequences,
 * checks `decoder->current + N >= decoder->end` BEFORE reading the trailing
 * bytes. But for the 1-byte / tail-byte cases (0x00..0xBF) it reads the lead
 * byte unconditionally with no bounds check against `end`. A truncated buffer
 * whose last byte is a bare lead/tail byte lets `current` advance past `end`,
 * and the next getc reads one byte out of bounds. The PoC "<w" exercises the
 * SSML '<' tag scanner in ReadClause which keeps calling GetC() in a loop
 * until '>' or EOF — a classic way to run the decoder off the end.
 *
 * The anchored crash comes in through the standard espeak_Synth path with the
 * same bytes-to-API mapping as the reference harness. BEFORE anchoring we
 * drive the OTHER public synthesis entry points the reference harness never
 * touches (espeak_TextToPhonemes, espeak_Synth_Mark, espeak_Key, espeak_Char)
 * so coverage of those routes-in is recorded even on the vulnerable build,
 * where the anchored call aborts.
 *
 * We also add an oracle: text_decoder / clause processing must be idempotent
 * in the trivial sense that running the same bytes twice through the
 * phonemizer (which fully re-decodes the input) must not read past the buffer
 * and must return a deterministic (length-stable) phoneme string. A violation
 * of determinism given identical input and identical engine state is a bug no
 * sanitizer flags on its own.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(const int *argc, char ***argv)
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
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Same bytes-to-API mapping as the reference harness: NUL-terminated
	 * copy of the raw input, passed as UTF-8 text. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* ---- EXPLORE BEFORE ANCHOR ----------------------------------------
	 * Each of these routes the same truncated/odd UTF-8 bytes through a
	 * different public synthesis entry point, all of which ultimately funnel
	 * into TranslateClause -> ReadClause -> GetC -> text_decoder_getc ->
	 * string_decoder_getc_utf_8, i.e. the same decoder root cause but along
	 * paths the reference harness (and prior harnesses) never drove.
	 * On the vulnerable build the anchored espeak_Synth below aborts, so the
	 * coverage from these calls is what makes this harness distinct.
	 */

	/* 1) espeak_TextToPhonemes: a DIFFERENT top-level route into
	 *    TranslateClause (via espeak_TextToPhonemes, not SpeakNextClause).
	 *    It also re-decodes the whole buffer with the same UTF-8 getc. */
	{
		const void *tp = (const void *)str;
		/* Oracle candidate: phonemizing the same bytes twice from the same
		 * pointer-reset state must produce the same-length result. */
		const void *tp1 = tp;
		const char *ph1 = espeak_TextToPhonemes(&tp1, espeakCHARS_UTF8,
		                                        0 /* ipa off */);
		size_t len1 = ph1 ? strlen(ph1) : (size_t)-1;

		const void *tp2 = (const void *)str;
		const char *ph2 = espeak_TextToPhonemes(&tp2, espeakCHARS_UTF8,
		                                        0);
		size_t len2 = ph2 ? strlen(ph2) : (size_t)-1;

		/* Both calls started from the identical NUL-terminated buffer and
		 * identical engine state; a correct decoder/translator is
		 * deterministic here. Divergence means decoder state leaked across
		 * calls or an out-of-bounds read produced input-dependent bytes. */
		if (len1 != len2 ||
		    (ph1 && ph2 && len1 != (size_t)-1 && memcmp(ph1, ph2, len1) != 0)) {
			fprintf(stderr,
			        "[oracle:phonemes-nondeterministic] "
			        "len1=%zu len2=%zu for size=%zu\n",
			        len1, len2, size);
			abort();
		}
	}

	/* 2) espeak_Key: routes through sync_espeak_Key -> Synthesize with the
	 *    key-name text. Feeds the leading bytes as a key name (NUL-terminated
	 *    short string), another decoder path never covered. */
	{
		char keybuf[16];
		size_t klen = size < sizeof(keybuf) - 1 ? size : sizeof(keybuf) - 1;
		memcpy(keybuf, data, klen);
		keybuf[klen] = 0;
		espeak_Key(keybuf);
	}

	/* 3) espeak_Char: routes through sync_espeak_Char -> Synthesize. Build a
	 *    wide char from the first bytes so odd codepoints exercise
	 *    clause_type_from_codepoint / the single-char decode path. */
	{
		wchar_t wc = (wchar_t)data[0];
		if (size >= 2)
			wc |= ((wchar_t)data[1]) << 8;
		espeak_Char(wc);
	}

	/* 4) espeak_Synth_Mark: routes through sync_espeak_Synth_Mark ->
	 *    Synthesize, a sibling of the anchored sync_espeak_Synth path, with
	 *    an index-mark argument also carved from the input. */
	{
		char mark[8];
		size_t mlen = size < sizeof(mark) - 1 ? size : sizeof(mark) - 1;
		memcpy(mark, data, mlen);
		mark[mlen] = 0;
		espeak_Synth_Mark((const char *)str, size + 1, mark,
		                  0, synth_flags, NULL, NULL);
	}

	/* ---- ANCHOR --------------------------------------------------------
	 * Finally reproduce the exact reference-harness call that the recorded
	 * PoC was shaped for. On the vulnerable build this triggers the known
	 * decoder overflow; on the fixed build execution continues and the
	 * fuzzer explores from everything above.
	 */
	espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}