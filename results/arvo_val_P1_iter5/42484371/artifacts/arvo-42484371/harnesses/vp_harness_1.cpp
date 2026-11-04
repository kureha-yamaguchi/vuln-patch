#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// In-memory file name for the raw LERC2 blob.
#define MEM_FILENAME "/vsimem/lerc2_h2_test"

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        // Keep decoders quiet and small; register formats once.
        CPLSetConfigOption("CPL_DEBUG", "OFF");
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // The recorded PoC is a raw Lerc2 blob that the MRF/LERC raw-open path
    // recognises directly (header magic "Lerc2 ..."). We pass the fuzz bytes
    // through to GDALOpen the SAME way the reference harness does: whole
    // buffer, no length prefix, no re-encoding. This keeps the seed PoC valid.
    //
    // To steer execution into the BitStuffer2::Decode branch of ReadTile
    // (comprFlag & 3 == 1), we don't rebuild the whole header (that would risk
    // desyncing with the real parser and losing the branch). Instead we take
    // the most direct route first: feed the input unchanged so the fuzzer,
    // seeded with the PoC, can mutate the per-tile comprFlag byte and the
    // BitStuffer2 header fields that follow it. The tile flag byte in the PoC
    // sits well inside the blob; its low two bits select the mode and bits 2-5
    // the test code which must match ((j0>>3)&15). For a single small tile j0
    // is 0, so test code 0 with comprFlag low bits == 1 selects the bit-stuffed
    // path we want to exercise.
    //
    // We additionally offer, on part of the input space, a lightly-shaped
    // variant: if the input already looks like a Lerc2 blob we nudge the first
    // tile's compression byte toward comprFlag==1 so the fuzzer starts inside
    // the right dialect rather than having to rediscover it. The nudge is
    // carved from a control byte so libFuzzer still owns the choice.

    if (size == 0 || size > (size_t)(1 << 20))
        return 0;

    // Work on a mutable copy so we may optionally splice the comprFlag.
    uint8_t *blob = (uint8_t *)malloc(size);
    if (!blob)
        return 0;
    memcpy(blob, data, size);

    // Detect the Lerc2 magic prefix. The header begins with the ASCII tag
    // "Lerc2 " in the recorded PoC ("Lerc2 Cnt..."). If present, we locate a
    // plausible per-tile comprFlag position and, under control of one carved
    // bit, force its low two bits to 1 (bit-stuffed) while leaving the test
    // code bits (2-5) and offset-type bits (6-7) under fuzzer control. This
    // biases execution toward BitStuffer2::Decode without clamping the
    // adversarial fields the sibling bug depends on.
    static const char kMagic[6] = { 'L', 'e', 'r', 'c', '2', ' ' };
    if (size >= 6 && memcmp(blob, kMagic, 6) == 0)
    {
        // Use the last byte of the blob as an out-of-band control knob for the
        // harness's shaping decision (the fuzzer owns it; mutating it flips
        // between the raw PoC path and the comprFlag-forced path).
        uint8_t knob = blob[size - 1];

        if (knob & 0x01)
        {
            // Choose a splice offset from carved bytes, anywhere past the
            // fixed header region. This tends to land on or near a per-tile
            // flag byte, letting the fuzzer drive the BitStuffer2 header that
            // follows comprFlag==1.
            size_t hdrLen = 6;
            if (size > hdrLen + 4)
            {
                size_t span = size - hdrLen;
                size_t off = hdrLen +
                    ((size_t)blob[hdrLen] |
                     ((size_t)blob[hdrLen + 1] << 8)) % span;
                if (off < size)
                {
                    // Force comprFlag low bits to 01 (bit-stuffed) while
                    // preserving the high bits (test code / offset dt) so the
                    // integrity check and offset read remain fuzzer-driven.
                    blob[off] = (uint8_t)((blob[off] & 0xFC) | 0x01);
                }
            }
        }
    }

    // Install the (possibly shaped) buffer as an in-memory file. GDAL takes
    // ownership of a copy semantics via FALSE (do not take ownership), so we
    // must keep `blob` alive until after we close the handle.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME, reinterpret_cast<GByte *>(blob), (vsi_l_offset)size,
        FALSE);
    if (!fp)
    {
        free(blob);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open as a GDAL dataset. The MRF driver's raw-LERC open path recognises
    // the Lerc2 blob and derives pagesize from the header, so a checksum read
    // drives IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode ->
    // ReadTiles -> ReadTile -> BitStuffer2::Decode.
    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        bool bDoCheckSum = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize,
                             &nBlockYSize);
            if (nBlockYSize == 0 ||
                nBlockXSize > 10 * 1024 * 1024 / (nBlockYSize ? nBlockYSize : 1))
                bDoCheckSum = false;
        }
        if (bDoCheckSum)
        {
            const int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
            const int nYSize = std::min(1024, GDALGetRasterYSize(hDS));
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                // This is the exact call that pumps the decoder, reaching
                // ReadTile and, on the comprFlag==1 branch, BitStuffer2::Decode
                // with a numElements/numBits header the fuzzer controls and no
                // remaining-byte budget.
                GDALChecksumImage(hBand, 0, 0, nXSize, nYSize);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    // Tear down the in-memory file; we still own `blob` (FALSE above).
    VSIUnlink(MEM_FILENAME);
    free(blob);

    return 0;
}