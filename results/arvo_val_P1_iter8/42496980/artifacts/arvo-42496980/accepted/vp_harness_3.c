#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

/* Punctuation characters that drive AnnouncePunctuation's GetC() loop.
   We keep the payload dominated by these so execution stays in the
   punctuation-announcement path and away from the letter/number
   translation stage (TranslateLetter/LookupDict2) that carries an
   unrelated translator-lifetime use-after-free. */
static const char punct_set[] = ".,;:!?-()[]{}\"'/\\";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		/* Pin a plain Latin voice up front so no voice/language switch
		   happens mid-clause (that switch is what frees the translator
		   in the unrelated UAF). */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* Need at least a couple of control bytes plus some payload. */
	if (size < 2)
		return 0;

	/* Carve controlling fields from the tail so the fuzzer owns the
	   whole range of each (do not clamp to "safe" values). */
	uint8_t mode_byte  = data[size - 1];
	uint8_t flags_byte = data[size - 2];

	/* H2 scaffold: enable punctuation announcement. Give the fuzzer the
	   whole mode space; espeakPUNCT_ALL (2) is the one that enables the
	   AnnouncePunctuation GetC loop most broadly, but let it range. */
	int punct_mode = mode_byte % 3; /* 0=NONE,1=ALL,2=SOME */
	espeak_SetParameter(espeakPUNCTUATION, punct_mode, 0);
	if (punct_mode == 2) {
		/* espeakPUNCT_SOME needs a punctuation list; provide one so the
		   SOME branch also exercises per-character announcement. */
		static const wchar_t plist[] = { L'.', L',', L';', L':',
		                                 L'!', L'?', L'-', 0 };
		espeak_SetPunctuationList(plist);
	}

	/* Keep AUTO encoding so the auto-decoder getc chain is exercised;
	   optionally toggle SSML from a fuzz bit so both the punctuation
	   lookahead and the plain-text lookahead can be reached. */
	int synth_flags = espeakCHARS_AUTO;
	if (flags_byte & 0x01)
		synth_flags |= espeakSSML;
	if (flags_byte & 0x02)
		synth_flags |= espeakPHONEMES;

	/* Payload is everything except the two trailing control bytes. */
	size_t payload_len = size - 2;

	/* Build the text buffer. To stay inside the punctuation path and
	   away from the letter/dictionary translation stage, remap any
	   ASCII alphanumerics in the payload into punctuation characters.
	   This keeps real words (which drive TranslateLetter/LookupDict2
	   and the unrelated translator-lifetime UAF) out of the stream
	   while leaving the fuzzer free to shape runs of punctuation that
	   end exactly at the buffer edge (the H2 over-read condition). */
	char *str = (char *)malloc(payload_len + 1);
	if (!str)
		return 0;

	for (size_t i = 0; i < payload_len; i++) {
		uint8_t b = data[i];
		if ((b >= 'a' && b <= 'z') ||
		    (b >= 'A' && b <= 'Z') ||
		    (b >= '0' && b <= '9')) {
			/* Fold alphanumerics onto a punctuation character so the
			   fuzzer can still steer which one, but no word emerges. */
			str[i] = punct_set[b % (sizeof(punct_set) - 1)];
		} else if (b == 0) {
			/* Avoid an early NUL so the whole buffer is fed to the
			   decoder and the lookahead can run off the end. */
			str[i] = punct_set[0];
		} else {
			/* Pass through other bytes verbatim (spaces, punctuation,
			   high bytes that drive the auto/codepage decoder tails). */
			str[i] = (char)b;
		}
	}
	str[payload_len] = 0;

	/* Drive the real public API the same way the reference harness does:
	   NUL-terminated buffer, size+1, POS_CHARACTER. This reaches
	   sync_espeak_Synth -> Synthesize -> SpeakNextClause ->
	   TranslateClause -> ReadClause -> AnnouncePunctuation -> GetC ->
	   text_decoder_getc -> string_decoder_getc_* at the buffer edge. */
	espeak_Synth((char *)str, payload_len + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}