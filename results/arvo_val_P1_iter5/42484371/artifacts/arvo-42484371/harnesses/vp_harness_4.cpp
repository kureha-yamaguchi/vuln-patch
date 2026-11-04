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

// GDALGetRandomRasterSample is a public C entry point declared in gdal.h
// It walks GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode
// giving a route into the Lerc2 tile decoders that is distinct from GDALChecksumImage.

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        inited = true;
    }
}

// Write a little-endian value into a buffer
static void putLE(unsigned char* p, uint64_t v, int n)
{
    for (int i = 0; i < n; i++)
        p[i] = (unsigned char)((v >> (8 * i)) & 0xff);
}

#define MEM_LERC "/vsimem/lerc_h3.lerc"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 8)
        return 0;

    // We build a raw Lerc2 blob in the harness so the fuzzer starts inside
    // the right dialect (tiled, constant-offset tile, wide dt). The fuzz bytes
    // control the header fields that steer ReadTile toward the comprFlag==3
    // branch and ReadVariableDataType with a wide (Int32 / Float64) offset.
    //
    // Two input modes:
    //   mode 0: feed the fuzz bytes verbatim (anchors the recorded PoC, which
    //           is itself a raw Lerc2 blob starting with "Lerc2 ").
    //   mode 1: synthesise a Lerc2 header from the fuzz bytes, splicing the
    //           controlling fields (dt, microBlockSize, comprFlag) and letting
    //           the fuzzer own bits67/dt.
    //
    // We select the mode from the first carved byte so libFuzzer can explore
    // both; the PoC (begins with 'L') falls into mode 0.

    const unsigned char* fz = data;
    size_t fzlen = size;

    // Buffer we hand to GDAL (owned by VSI mem file).
    unsigned char* blob = nullptr;
    size_t bloblen = 0;

    bool synth = (fz[0] & 1) == 1 && !(fzlen >= 6 && memcmp(fz, "Lerc2 ", 6) == 0);

    if (!synth)
    {
        // Pass the fuzz bytes through verbatim (PoC anchor).
        blob = (unsigned char*)VSIMalloc(fzlen ? fzlen : 1);
        if (!blob) return 0;
        memcpy(blob, fz, fzlen);
        bloblen = fzlen;
    }
    else
    {
        // Synthesise a minimal Lerc2 v1 header. Layout (per Lerc2.cpp
        // GetHeaderInfo / ComputeNumBytesHeader): a magic/version string
        // "Lerc2 " then a version int, then a struct of ints/doubles.
        //
        // The exact field order is taken from the PoC bytes: it begins
        //   "Lerc2 " (6) then little-endian ints. We mirror that layout and
        // overwrite only the fields we want the fuzzer to drive, so the parse
        // succeeds and reaches tile decoding with a wide dt.
        //
        // We don't know every byte offset for certain, so we start from a
        // copy of the fuzz tail (giving the fuzzer full control of the body)
        // and stamp a valid-looking prefix on top.

        size_t cap = fzlen + 64;
        blob = (unsigned char*)VSIMalloc(cap);
        if (!blob) return 0;
        memset(blob, 0, cap);

        size_t off = 0;
        memcpy(blob + off, "Lerc2 ", 6);
        off += 6;

        // Remaining bytes: copy the fuzz payload after the prefix so the
        // fuzzer controls version, nRows/nCols, microBlockSize, numValidPixel,
        // dt, maxZError, zMin/zMax, blobSize, flags and the per-tile comprFlag.
        size_t copyn = fzlen > 1 ? (fzlen - 1) : 0;
        if (copyn > cap - off) copyn = cap - off;
        memcpy(blob + off, fz + 1, copyn);
        off += copyn;

        // Nudge a couple of early int fields to encourage a tiny tiled image
        // with a wide dt so ReadVariableDataType reads 4/8 bytes near the end.
        // These overwrite whatever the fuzzer put there; the fuzzer can still
        // steer via other fields and via mode 0.
        if (off >= 6 + 7 * 4 + 1)
        {
            // Heuristic field slots after the "Lerc2 " magic (version int first).
            // Keep dimensions small so the single tile's flag byte + offset
            // land right at the truncated tail.
            putLE(blob + 6 + 0 * 4, 1, 4);   // version = 1 (skip Huffman path)
            // leave the rest for the fuzzer
        }

        bloblen = off;
    }

    // Create the in-memory file (GDAL takes ownership of 'blob' with bTakeOwnership=TRUE).
    VSILFILE* fp = VSIFileFromMemBuffer(MEM_LERC, (GByte*)blob, (vsi_l_offset)bloblen, TRUE);
    if (fp)
        VSIFCloseL(fp);
    else
    {
        VSIFree(blob);
        return 0;
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // A raw Lerc2 blob is opened by the MRF driver's LERC path. Prepend the
    // required MRF recognition is driver-internal; GDALOpen on the raw blob
    // reproduces the recorded PoC's open path (the reference harness opens the
    // exact same memory file by name).
    GDALDatasetH hDS = GDALOpen(MEM_LERC, GA_ReadOnly);

    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 10) nBands = 10;

        int xs = GDALGetRasterXSize(hDS);
        int ys = GDALGetRasterYSize(hDS);

        // Guard against absurd block sizes (mirror reference harness).
        bool bDo = true;
        if (nBands > 0)
        {
            int bx = 0, by = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &bx, &by);
            if (by > 0 && bx > 10 * 1024 * 1024 / by)
                bDo = false;
            if (bx <= 0 || by <= 0)
                bDo = false;
        }

        if (bDo && nBands > 0 && xs > 0 && ys > 0)
        {
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (!hBand) continue;

                // NEW ROUTE: GDALGetRandomRasterSample drives GetLockedBlockRef
                // -> IReadBlock -> LERC decode, distinct from GDALChecksumImage.
                // It allocates its own sample buffer and reads blocks, taking
                // the same unbounded-cursor path into ReadTile/ReadVariableDataType.
                int nSamples = 16;
                float* pafSamp = (float*)VSIMalloc(sizeof(float) * nSamples);
                if (pafSamp)
                {
                    GDALGetRandomRasterSample(hBand, nSamples, pafSamp);
                    VSIFree(pafSamp);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_LERC);
    return 0;
}