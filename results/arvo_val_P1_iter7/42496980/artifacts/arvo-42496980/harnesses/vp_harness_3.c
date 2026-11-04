#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0; /* keep going, never request stop */
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	/* mirror the reference harness data-path discovery */
	extern char *filepath;
	return 0;
}

/*
 * H2: drive string_decoder_getc_wchar at end-of-buffer.
 *
 * We select espeakCHARS_WCHAR so Synthesize installs the wchar_t decoder,
 * then feed a wchar_t buffer whose LAST codepoint is one of the ReadClause
 * look-ahead triggers ('<', '&', or punctuation). ReadClause then calls
 * GetC() again past the final element -> string_decoder_getc_wchar reads
 * *decoder->current++ one wchar_t past end.
 *
 * To avoid the unrelated LookupDict2 use-after-free in the dictionary/letter
 * lookup stage, we keep the clause content non-alphabetic: we restrict the
 * body codepoints to a small set of SSML/punctuation/whitespace characters
 * that drive the GetC look-ahead paths but never produce real words that
 * SetTranslator2/LookupLetter/LookupDict2 would translate.
 */

/* codepoints that drive ReadClause look-ahead but are not translatable words */
static const wchar_t trigger_set[] = {
	L'<', L'&', L'#', L';', L'/', L'!', L'?',
	L'.', L',', L':', L' ', L'\n', L'>', L'\t'
};
#define N_TRIG (sizeof(trigger_set)/sizeof(trigger_set[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;
	/* bound work so the fuzzer stays fast and buffers stay small */
	if (size > 512)
		size = 512;

	/* First byte selects whether the SSML scanners are enabled; leave the
	 * fuzzer control of that bit explicitly rather than clamping it. */
	uint8_t ctrl = data[0];
	int ssml = (ctrl & 1) ? espeakSSML : 0;

	const uint8_t *body = data + 1;
	size_t blen = size - 1;

	/* Build a wchar_t buffer. Each payload byte maps to one trigger-set
	 * codepoint, so content is non-alphabetic (avoids the dictionary
	 * lookup UAF) while still exercising '<', '&', punctuation look-ahead.
	 * The buffer is NUL-terminated; its last meaningful codepoint is one of
	 * the look-ahead triggers so GetC is called again at end-of-buffer. */
	size_t nwc = blen; /* number of trigger codepoints */
	if (nwc == 0)
		nwc = 1;

	wchar_t *wbuf = (wchar_t *)malloc((nwc + 1) * sizeof(wchar_t));
	if (!wbuf)
		return 0;

	for (size_t i = 0; i < blen; i++)
		wbuf[i] = trigger_set[body[i] % N_TRIG];
	if (blen == 0)
		wbuf[0] = L'<';

	/* Force the very last codepoint to be a look-ahead trigger so the
	 * clause does not simply end cleanly: this is what makes ReadClause
	 * perform the unchecked post-loop GetC() at EOF on the wchar decoder. */
	wbuf[nwc - 1] = (body ? trigger_set[(blen ? body[blen - 1] : 0) %
	                 (sizeof("<&.")-1 ? N_TRIG : N_TRIG)] : L'<');
	/* deterministic preference for '<' / '&' to hit the SSML scanners */
	{
		uint8_t sel = (uint8_t)(ctrl >> 1);
		if      ((sel & 3) == 0) wbuf[nwc - 1] = L'<';
		else if ((sel & 3) == 1) wbuf[nwc - 1] = L'&';
		else if ((sel & 3) == 2) wbuf[nwc - 1] = L'.';
		else                     wbuf[nwc - 1] = L'?';
	}

	wbuf[nwc] = 0;

	/* size in bytes for the wchar payload (as espeak_Synth expects a byte
	 * size for the buffer when size is meaningful) */
	size_t byte_size = (nwc + 1) * sizeof(wchar_t);

	/* The real public API, driving into Synthesize -> SpeakNextClause ->
	 * TranslateClause -> ReadClause -> GetC -> text_decoder_getc ->
	 * string_decoder_getc_wchar, with the wchar decoder selected. */
	espeak_Synth((const char *)wbuf, byte_size, 0, POS_CHARACTER, 0,
	             espeakCHARS_WCHAR | ssml, NULL, NULL);

	/* Keep an anchor-style call too, but with a POS_CHARACTER skip derived
	 * from the control byte so leftover ungot state / skip_characters paths
	 * (Eof() false while position carried) are also exercised. */
	espeak_Synth((const char *)wbuf, byte_size, (unsigned)(ctrl & 3),
	             POS_CHARACTER, 0, espeakCHARS_WCHAR | ssml, NULL, NULL);

	free(wbuf);
	return 0;
}