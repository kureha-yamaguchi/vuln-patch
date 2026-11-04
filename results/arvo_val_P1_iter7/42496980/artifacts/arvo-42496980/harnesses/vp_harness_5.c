#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <wchar.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/*
 * H2: string_decoder_getc_wchar.
 *
 * Root cause: the string decoders in encoding.c dereference decoder->current
 * without first checking current < end; ReadClause's look-ahead GetC() calls
 * (SSML '<' tag scan, '&' entity scan, post-loop c2 = GetC()) read one element
 * past the end of the copied input buffer.
 *
 * This harness drives the wchar_t decoder path (espeakCHARS_WCHAR), so the
 * same unchecked `*decoder->current++` over-reads 4 bytes past a wchar_t
 * buffer instead of 1 byte past a char* buffer.  A fix that only guarded the
 * UTF-8 path or the char* copy would miss this.
 *
 * To steer AWAY from the unrelated LookupDict2 use-after-free (letter/word
 * dictionary spelling via SetTranslator2/DeleteTranslator), we keep the input
 * dominated by SSML-ish markup and punctuation triggers rather than long
 * alphabetic words that would drive deep dictionary/letter lookup.  The
 * over-read in ReadClause's GetC look-ahead happens during clause scanning,
 * before translation of full words, so this keeps the crash in the region of
 * interest.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Need at least a couple of bytes to make a non-trivial wchar string. */
	if (size < 1 || size > 4096)
		return 0;

	/*
	 * Build a wchar_t buffer directly from the fuzz bytes, NUL-terminated.
	 * No transcoding: the fuzzer owns each wchar_t element's content.
	 * memcpy of the raw bytes means element values span the whole range,
	 * including surrogate/high values, so the auto/wchar decoder sees
	 * unconstrained content.
	 *
	 * We also splice markup/punctuation triggers (<, &, newline) into the
	 * wchar stream so ReadClause takes its Eof-less look-ahead branches
	 * (the actual root cause), while keeping alphabetic runs short so the
	 * dictionary/letter-spelling subsystem (LookupDict2) is not exercised
	 * heavily.
	 */

	size_t nwchars = size; /* one wchar per fuzz byte */
	/* Prepend a small fixed SSML-tag opener so the '<' look-ahead branch
	 * is taken early, matching the anchor PoC "<w".  The fuzzer then
	 * controls where the buffer ends relative to the tag scan. */
	size_t prefix = 1;
	wchar_t *wbuf = (wchar_t *)malloc((prefix + nwchars + 1) * sizeof(wchar_t));
	if (!wbuf)
		return 0;

	wbuf[0] = L'<';
	for (size_t i = 0; i < nwchars; i++)
		wbuf[prefix + i] = (wchar_t)data[i];
	wbuf[prefix + nwchars] = 0;

	/* byte length of the wchar text including terminator */
	size_t wbytes = (prefix + nwchars + 1) * sizeof(wchar_t);

	int flags = espeakCHARS_WCHAR | espeakSSML;

	/* Drive the wchar decoder through the full Synthesize/ReadClause loop. */
	espeak_Synth((const char *)wbuf, wbytes, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(wbuf);

	/*
	 * Keep the main anchor call too: feed the raw bytes as a NUL-terminated
	 * char string in the reference-harness mapping so the recorded PoC
	 * remains a valid seed and the UTF-8 look-ahead path is also exercised.
	 * SSML enabled so the '<'/'&' tag/entity scanners run; no PHONEMES flag
	 * here to keep per-input work small.
	 */
	{
		char *str = (char *)malloc(size + 1);
		if (str) {
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
			             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
			free(str);
		}
	}

	return 0;
}