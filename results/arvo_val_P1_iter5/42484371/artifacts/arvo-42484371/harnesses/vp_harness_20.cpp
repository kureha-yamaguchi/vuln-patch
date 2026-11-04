#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// This harness drives a raw-Lerc2 blob through GDAL's MRF LERC decode path,
// aiming at the comprFlag==1 (bit-stuffed) tile branch so execution reaches
// LercNS::BitStuffer2::Decode (called from Lerc2::ReadTile). We keep the
// recorded-PoC byte mapping (raw bytes -> in-memory file -> GDALOpen), but we
// open a NEW ROUTE into the region: instead of GDALChecksumImage we drive the
// decode through GDALRasterIO with a window that is deliberately NOT block /
// raster aligned, so GDALRasterBand::IRasterIO takes the per-pixel copy path
// rather than the packed fast path used by the checksum route. Both still fan
// into GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress ->
// Lerc2::Decode -> ReadTiles -> ReadTile, but via a distinct caller.

#define MEM_FILENAME "/vsimem/lerc2_bitstuffer_test"

static void ensure_init()
{
    static bool done = false;
    if (!done)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    // Pass the fuzzer input through to GDAL exactly as the reference harness
    // does: raw bytes become an in-memory file, then GDALOpen auto-detects.
    // The seeded PoC is a raw "Lerc2 Cnt" blob; mutations of it stay valid
    // seeds for the MRF raw-LERC open path. We do NOT re-encode the bytes.
    //
    // To bias the fuzzer toward the bit-stuffed tile branch (comprFlag&3 == 1)
    // without destroying the PoC mapping, we only patch a couple of tail bytes
    // when the blob already looks like a Lerc2 container; otherwise we leave it
    // untouched so the anchored PoC reproduces verbatim.

    if (size == 0 || size > (1u << 20))
        return 0;

    // Make a mutable copy so we can optionally steer per-tile flag bytes.
    uint8_t *buf = static_cast<uint8_t *>(malloc(size));
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    // If this looks like a Lerc2 blob ("Lerc2 " magic), try to steer the
    // FIRST per-tile compression flag byte toward the bit-stuffer branch.
    // The header is fixed-width; the readDataOneSweep flag + first tile flag
    // sit a short distance in. We carve a steering nibble from the LAST input
    // byte so libFuzzer owns the choice of mode/testcode, and only apply it
    // when the input is large enough that we are plausibly inside tile data.
    const char kMagic[] = "Lerc2 ";
    bool looksLerc2 = (size >= 6 && memcmp(buf, kMagic, 5) == 0);

    if (looksLerc2 && size >= 64)
    {
        // Steering bytes carved from the fuzz input itself. We do NOT clamp
        // to "safe" values -- the whole point is to let numBits / numElements
        // and the comprFlag run wild into BitStuffer2::Decode.
        uint8_t steer = data[size - 1];

        // comprFlag layout used by Lerc2::ReadTile:
        //   bits 0-1 : mode (1 == bit-stuffed -> BitStuffer2::Decode)
        //   bits 2-5 : testCode, must equal (j0>>3)&15; for the first tile
        //              (j0 == 0) that is 0, so clear these bits to pass.
        //   bits 6-7 : offset data type selector (bits67)
        uint8_t bits67 = (steer & 0x03);
        uint8_t comprFlag = static_cast<uint8_t>(0x01 | (bits67 << 6));

        // Probe a span of candidate tile-flag offsets just past the header
        // region and splice the steered comprFlag in a couple of spots. These
        // are heuristics; mutation drives the actual layout. We keep testCode
        // bits = 0 (first tile) so ReadTile does not early-return.
        size_t off0 = 50; // near where PoC's tile region begins (70-byte PoC)
        if (off0 < size)
            buf[off0] = comprFlag;

        // Also derive a BitStuffer2-shaped numBits byte + numElements right
        // after, carved from fuzz bytes so the fuzzer controls the over-read.
        if (off0 + 1 < size)
            buf[off0 + 1] = data[0];       // numBitsByte (bit 5 = LUT mode)
        if (off0 + 2 < size)
            buf[off0 + 2] = data[1];       // leading numElements byte
    }

    VSILFILE *fp = VSIFileFromMemBuffer(MEM_FILENAME,
                                        reinterpret_cast<GByte *>(buf),
                                        static_cast<vsi_l_offset>(size),
                                        TRUE /* take ownership, free on unlink */);
    if (!fp)
    {
        free(buf);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0)
        {
            int nXSize = GDALGetRasterXSize(hDS);
            int nYSize = GDALGetRasterYSize(hDS);

            // Guard against absurd dimensions that would allocate huge
            // scratch buffers and slow the fuzzer down; still allow the small
            // tile sizes that reach the bit-stuffer path.
            if (nXSize > 0 && nYSize > 0 &&
                (static_cast<GIntBig>(nXSize) * nYSize) <= (4 * 1024 * 1024))
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
                if (hBand)
                {
                    GDALDataType eDT = GDALGetRasterDataType(hBand);
                    int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                    if (nDTSize <= 0) nDTSize = 1;

                    // NEW ROUTE: GDALRasterIO with a deliberately
                    // non-block-aligned, odd-sized window. This forces
                    // GDALRasterBand::IRasterIO down its per-pixel copy loop
                    // (not the packed fast path that GDALChecksumImage hits),
                    // yet still triggers GetLockedBlockRef -> IReadBlock ->
                    // LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles ->
                    // ReadTile -> BitStuffer2::Decode on the fixed build.
                    int winX = nXSize;
                    int winY = nYSize;

                    // Request a slightly resampled buffer (different buf size
                    // from window size) to exercise another IRasterIO branch.
                    int bufX = (winX > 1) ? (winX - 1) : winX;
                    int bufY = (winY > 1) ? (winY - 1) : winY;
                    if (bufX < 1) bufX = 1;
                    if (bufY < 1) bufY = 1;

                    size_t bytesNeeded =
                        static_cast<size_t>(bufX) *
                        static_cast<size_t>(bufY) *
                        static_cast<size_t>(nDTSize);
                    if (bytesNeeded > 0 && bytesNeeded <= (8u * 1024 * 1024))
                    {
                        void *pBuf = VSIMalloc(bytesNeeded);
                        if (pBuf)
                        {
                            // First call: resampled read (per-pixel path).
                            GDALRasterIO(hBand, GF_Read,
                                         0, 0, winX, winY,
                                         pBuf, bufX, bufY,
                                         eDT, 0, 0);

                            // Second call: full, aligned read -> packed path
                            // into the same decode region. Re-entrant use of
                            // the block cache after the first decode.
                            size_t fullBytes =
                                static_cast<size_t>(winX) *
                                static_cast<size_t>(winY) *
                                static_cast<size_t>(nDTSize);
                            if (fullBytes > 0 &&
                                fullBytes <= (8u * 1024 * 1024))
                            {
                                void *pFull = VSIMalloc(fullBytes);
                                if (pFull)
                                {
                                    GDALRasterIO(hBand, GF_Read,
                                                 0, 0, winX, winY,
                                                 pFull, winX, winY,
                                                 eDT, 0, 0);
                                    VSIFree(pFull);
                                }
                            }
                            VSIFree(pBuf);
                        }
                    }
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    // buf is owned by the VSI mem file (TRUE ownership); unlink frees it.
    VSIUnlink(MEM_FILENAME);

    return 0;
}