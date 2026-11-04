#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H2 harness: AnnouncePunctuation site.
 *
 * Root cause: the per-encoding getc routines dereference *decoder->current
 * before checking it against decoder->end, relying on callers to have checked
 * text_decoder_eof() first. AnnouncePunctuation() (readclause.c) is reached
 * when option_punctuation != 0; it calls GetC() to consume runs of repeated
 * punctuation (c2 == c1) WITHOUT re-checking Eof() before each read, so text
 * that ends in a run of punctuation ("!!", "...", etc.) can read one past the
 * end of the heap text buffer through string_decoder_getc_utf_8 and siblings.
 *
 * Unlike the PoC (SSML "<w" tag path), here we turn punctuation-announcement
 * mode ON before synthesis and let the fuzzer drive trailing punctuation runs.
 *
 * Mapping of (data, size) to the API is kept identical to the reference
 * harness (NUL-terminated copy, size+1 passed) so the recorded 2-byte PoC
 * remains a valid seed. We carve only a single control byte from the TAIL of
 * the input (not prepended) to pick the punctuation mode and the decoder
 * encoding flag, leaving the text payload unchanged for the fuzzer to mutate.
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

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath ? filepath : ".", 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Carve one control byte from the tail. The text payload is everything
	 * before it, passed verbatim. For tiny inputs (like the 2-byte PoC) we
	 * fall back to using the whole buffer as text with a default control. */
	size_t text_len;
	unsigned char ctrl;
	if (size >= 1) {
		ctrl = data[size - 1];
		text_len = size - 1;
	} else {
		ctrl = 0;
		text_len = 0;
	}

	/* Keep the PoC intact: if the input is short, don't strip the control
	 * byte away from the meaningful text — feed the whole thing. */
	if (size <= 2) {
		ctrl = 0;
		text_len = size;
	}

	/* Punctuation-announcement mode: drive option_punctuation != 0.
	 * Low 2 bits select NONE/ALL/SOME; this gives libFuzzer the full range
	 * including the modes that enable AnnouncePunctuation's GetC loop. */
	int punct_mode;
	switch (ctrl & 0x03) {
	case 0: punct_mode = espeakPUNCT_NONE; break;
	case 1: punct_mode = espeakPUNCT_ALL;  break;
	case 2: punct_mode = espeakPUNCT_SOME; break;
	default: punct_mode = espeakPUNCT_ALL; break;
	}
	espeak_SetParameter(espeakPUNCTUATION, punct_mode, 0);

	/* If SOME mode, give it a punctuation list so the branch is live for
	 * common trailing punctuation. espeak_SetPunctuationList takes wchar_t. */
	if (punct_mode == espeakPUNCT_SOME) {
		static const wchar_t punctlist[] =
			L".,;:!?-\"'()[]<>&#*+/\\@~=";
		espeak_SetPunctuationList(punctlist);
	}

	/* Select the decoder getc via flags. Reuse the reference harness's flag
	 * set (UTF-8 path, so the PoC stays valid) and optionally toggle SSML and
	 * encoding from control bits so sibling decoder getc routines are
	 * exercised too. */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES;
	if (ctrl & 0x04)
		synth_flags |= espeakSSML;
	/* Bit toggles encoding selection between UTF8 and AUTO to vary which
	 * string_decoder_getc_* is wired in. */
	if (ctrl & 0x08)
		synth_flags = (synth_flags & ~espeakCHARS_UTF8) | espeakCHARS_AUTO;

	char *str = malloc(text_len + 1);
	if (!str)
		return 0;
	memcpy(str, data, text_len);
	str[text_len] = 0;

	espeak_Synth((char *)str, text_len + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);

	/* Restore a benign punctuation setting so state does not leak across
	 * iterations in a way that masks the mode we meant to test. */
	espeak_SetParameter(espeakPUNCTUATION, espeakPUNCT_NONE, 0);

	return 0;
}