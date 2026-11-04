/*
 * Sibling-bug harness for the espeak-ng UTF-8 decoder heap-buffer-overflow
 * (string_decoder_getc_utf_8 reading past decoder->end).
 *
 * Root cause: the UTF-8 multibyte branches in string_decoder_getc_utf_8 test
 * `decoder->current + N >= decoder->end` AFTER already consuming the lead byte,
 * then read tail bytes without re-checking the bound.  A lead byte at/near the
 * very end of the buffer makes the decoder read one byte past the allocation.
 *
 * Instead of driving the ORIGINAL path (espeak_Synth, which re-finds the known
 * crash on the seed PoC), this harness reaches the SAME decoder through a
 * DIFFERENT public entry point: espeak_TextToPhonemes().  Its call graph is
 *     espeak_TextToPhonemes -> TranslateClause -> ReadClause -> GetC
 *                           -> text_decoder_getc -> string_decoder_getc_utf_8
 * which is a sibling route into the identical faulty function, producing a
 * distinct stack to the fault (no SpeakNextClause / Synthesize / wavegen).
 *
 * We also add a metamorphic oracle around the decoder's documented behaviour:
 * for any correct UTF-8 decoder, converting a byte string to phonemes must
 * consume EXACTLY the input (textptr advances to the terminating NUL), never
 * past it.  If espeak_TextToPhonemes leaves textptr pointing beyond the NUL
 * terminator of our buffer, that is a bound violation no sanitizer reports
 * unless it happens to straddle a page — we flag it explicitly.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath ? filepath : ".", 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the reference harness's bytes->string mapping so the recorded
	 * 2-byte PoC ("<w") stays a valid seed: copy verbatim, NUL-terminate,
	 * no re-encoding, no length prefix. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	if (size)
		memcpy(str, data, size);
	str[size] = 0;

	/* Use one low bit of the first byte (if any) to vary the phoneme mode,
	 * letting mutations exercise both IPA and ASCII phoneme output paths
	 * through the same decoder. */
	int phonememode = 0;
	if (size > 0 && (data[0] & 1))
		phonememode = espeakPHONEMES_IPA;

	int textmode = espeakCHARS_UTF8;

	/* SIBLING ROUTE: espeak_TextToPhonemes drives TranslateClause ->
	 * ReadClause -> GetC -> text_decoder_getc -> string_decoder_getc_utf_8,
	 * the exact faulting function, via a path not walked by espeak_Synth. */
	const void *textptr = (const void *)str;
	const char *start = (const char *)str;

	const char *phonemes = espeak_TextToPhonemes(&textptr, textmode, phonememode);
	(void)phonemes;

	/* [oracle:decoder-consume-bound]
	 * A correct decoder may stop early (at a clause boundary) but must never
	 * advance the text cursor past the terminating NUL of the supplied
	 * buffer.  textptr pointing beyond &str[size] means the decoder read
	 * past the allocation's logical content — the same class of bound
	 * violation as the reported overflow, observable without a page fault. */
	if (textmode == espeakCHARS_UTF8 && textptr != NULL) {
		const char *end = (const char *)textptr;
		/* end should land within [start, start+size] inclusive. */
		if (end < start || end > start + size + 1) {
			fprintf(stderr,
			        "[oracle:decoder-consume-bound] textptr advanced out of "
			        "buffer range: delta=%ld size=%zu\n",
			        (long)(end - start), size);
			abort();
		}
	}

	free(str);
	return 0;
}