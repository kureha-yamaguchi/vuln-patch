#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * Harness H2: AnnouncePunctuation.
 *
 * Root cause: the per-encoding getc routines (string_decoder_getc_utf_8 and
 * siblings) dereference *decoder->current before checking it against
 * decoder->end, relying on every caller having checked text_decoder_eof()
 * first. ReadClause breaks that contract in several lookahead paths. This
 * harness drives the PUNCTUATION-announcement path: with option_punctuation
 * set, AnnouncePunctuation runs a GetC() loop over repeated punctuation
 * characters (c2 == c1) at the END of the buffer without checking Eof() first,
 * so trailing "!!" / "..." / ";;" etc. over-read past the heap text buffer.
 *
 * We keep the reference harness's bytes-to-API mapping (malloc(size+1), copy,
 * NUL-terminate, pass to espeak_Synth with the same style of flags) so the
 * recorded 2-byte "<w" PoC stays a valid seed, then diverge by enabling
 * espeakPUNCTUATION before synthesis and carving the punctuation mode and the
 * synth flags from the fuzz bytes.
 *
 * We deliberately steer AWAY from the unrelated LookupDict2 use-after-free:
 * that bug lives in the letter-translation / dictionary subsystem and is
 * reached through the normal word/letter translation stage. To keep the
 * driven input shaped toward the punctuation lookahead region (and to keep
 * per-input work small and the executions fast), we cap the payload size so
 * the translator does not spend time deep in alphabetic word translation.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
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

	if (size < 1)
		return 0;

	/* Keep per-input text small: the punctuation-lookahead over-read happens
	 * at the very end of the buffer, so a short text is enough. A large
	 * payload mostly feeds the word/letter translation stage (where the
	 * unrelated dictionary lifetime bug lives) and slows the fuzzer down. */
	if (size > 512)
		size = 512;

	/* Carve a control byte from the TAIL of the input (so it does not disturb
	 * the leading PoC bytes that seed this harness). It selects the
	 * punctuation-announcement mode, which enables AnnouncePunctuation's
	 * unchecked GetC loop. We give libFuzzer the whole range of the field. */
	uint8_t ctrl = data[size - 1];

	int punct_mode;
	switch (ctrl & 0x03) {
	case 0: punct_mode = espeakPUNCT_NONE; break;
	case 1: punct_mode = espeakPUNCT_ALL;  break;
	case 2: punct_mode = espeakPUNCT_SOME; break;
	default: punct_mode = espeakPUNCT_ALL; break;
	}

	/* espeakPUNCT_SOME consults a punctuation list; provide a small list that
	 * contains the common repeated-punctuation characters so the c2==c1
	 * consume loop in AnnouncePunctuation actually runs. */
	if (punct_mode == espeakPUNCT_SOME) {
		static const wchar_t punct_list[] = L".,;:!?-";
		espeak_SetPunctuationList(punct_list);
	}

	espeak_SetParameter(espeakPUNCTUATION, punct_mode, 0);

	/* Choose the synth flags. Keep the UTF-8 decoder in play (the crash frame
	 * is string_decoder_getc_utf_8) but let one bit of the control byte toggle
	 * SSML so the fuzzer can combine the punctuation path with the tag/entity
	 * lookahead paths too. PHONEMES mirrors the reference harness. */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES;
	if (ctrl & 0x04)
		synth_flags |= espeakSSML;

	/* Same bytes-to-API mapping as the reference harness: copy the raw fuzz
	 * bytes into a NUL-terminated buffer and hand them to espeak_Synth. The
	 * fuzzer owns and mutates these bytes; we do not re-encode them. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	espeak_Synth((char *) str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);

	/* Restore punctuation parameter so state does not leak across inputs. */
	espeak_SetParameter(espeakPUNCTUATION, espeakPUNCT_NONE, 0);

	return 0;
}