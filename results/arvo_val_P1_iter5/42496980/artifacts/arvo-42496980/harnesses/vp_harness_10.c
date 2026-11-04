#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * Assignment H4: drive string_decoder_getc_utf_8's 3-byte (0xE0) branch
	 * toward the off-by-one past-end read. The root cause is that the
	 * multibyte bound checks (current + N >= end) leave N-1 bytes still read
	 * after the lead byte. For the 3-byte branch, a trailing 0xE0 near the
	 * end of the decoded buffer is the shaping that matters.
	 *
	 * NEW ROUTE: we reach the decoder/getc path through espeak_SynthesizeMark
	 * (the classic non-_ng API that funnels through sync_espeak_Synth_Mark ->
	 * Synthesize -> SpeakNextClause -> TranslateClause -> ReadClause -> GetC
	 * -> text_decoder_getc -> string_decoder_getc_utf_8). No accepted harness
	 * calls espeak_SynthesizeMark, so the fixed build exercises this entry
	 * before we fall through to the anchoring espeak_Synth call.
	 *
	 * The fuzzer owns the raw bytes; we do NOT clamp the trailing lead byte.
	 * We only *bias* the tail toward 0xE0 so mutations start inside the
	 * 3-byte dialect, while leaving the fuzzer free to vary everything.
	 */

	/* Build a NUL-terminated buffer the same way the reference harness does:
	 * raw bytes copied verbatim, no re-encoding, no length prefix. */
	char *str = (char *)malloc(size + 2);
	if (!str)
		return 0;
	memcpy(str, data, size);

	/* Shape the controlling field for H4: ensure (when there is room) the
	 * buffer can end in a 3-byte lead byte so the 0xE0 branch is reached.
	 * We carve a single control byte from the input to decide whether to
	 * splice the 0xE0 lead at the end, giving libFuzzer the whole range of
	 * this decision rather than hard-coding it. */
	if (size >= 1) {
		uint8_t ctrl = data[0];
		if ((ctrl & 0x3) == 0 && size >= 1) {
			/* overwrite last payload byte with a 3-byte lead so that
			 * exactly one tail byte (the NUL / terminator region) remains,
			 * hitting the off-by-one current+2 >= end check. */
			str[size - 1] = (char)0xE0;
		}
	}
	str[size] = 0;      /* primary terminator */
	str[size + 1] = 0;  /* paranoia */

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* NEW ROUTE FIRST: espeak_SynthesizeMark -> sync_espeak_Synth_Mark ->
	 * Synthesize. This drives the shaped bytes through the same decoder/getc
	 * region via an entry point no accepted harness calls, so on the fixed
	 * build this whole path runs and the fuzzer explores from here. */
	espeak_SynthesizeMark((const char *)str, size + 1, "m1", 0,
	                      synth_flags, NULL, NULL);

	/* ANCHOR: the original PoC mapping (espeak_Synth with UTF-8 bytes).
	 * This reproduces the recorded crash on the vulnerable build and keeps
	 * the PoC a valid seed. Allocate a fresh copy because the library may
	 * still reference the previous decoder buffer. */
	{
		char *str2 = (char *)malloc(size + 1);
		if (str2) {
			memcpy(str2, data, size);
			str2[size] = 0;
			espeak_Synth((const char *)str2, size + 1, 0,
			             POS_CHARACTER, 0, synth_flags, NULL, NULL);
			free(str2);
		}
	}

	free(str);
	return 0;
}