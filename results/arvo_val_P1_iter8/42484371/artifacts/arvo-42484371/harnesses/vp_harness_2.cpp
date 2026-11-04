#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

#include <sys/types.h>
#include <unistd.h>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/test"
#endif

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        done = true;
        // Skip the CAD driver like the reference harness; LERC/MRF stays enabled.
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLSetConfigOption("CPL_DEBUG", "OFF");
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // ---- ANCHOR: feed the raw bytes to GDAL exactly like the reference
    //      harness does, so the recorded PoC lands on the same decode path.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE );
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = NULL;
    try {
        hDS = GDALOpen( MEM_FILENAME, GA_ReadOnly );
    } catch (...) {
        hDS = NULL;
    }

    if (hDS)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Guard against absurdly large block work the way the reference does.
        bool bDoWork = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize( GDALGetRasterBand(hDS, 1),
                              &nBlockXSize, &nBlockYSize );
            if (nBlockYSize > 0 &&
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bDoWork = false;
        }

        if (bDoWork && nXSize > 0 && nYSize > 0)
        {
            const int nWX = std::min(1024, nXSize);
            const int nWY = std::min(1024, nYSize);

            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (hBand == NULL)
                    continue;

                // ---- ANCHOR PATH: the reference harness's checksum call.
                //      This is the exact route that reaches
                //      GDALRasterBand::IRasterIO -> GetLockedBlockRef ->
                //      GDALMRFRasterBand::IReadBlock -> LERC_Band::Decompress
                //      -> Lerc2::Decode -> ReadTiles -> ReadTile.
                try {
                    GDALChecksumImage(hBand, 0, 0, nWX, nWY);
                } catch (...) {
                    GDALClose(hDS);
                    CPLPopErrorHandler();
                    return 0;
                }

                // ---- EXPLORE 1: direct RasterIO read into a caller-owned
                //      buffer with a DIFFERENT output data type than the
                //      native band type.  This drives GDALRasterBand::RasterIO
                //      -> IRasterIO -> GetLockedBlockRef -> IReadBlock ->
                //      LERC decode along a path GDALChecksumImage does not
                //      take (non-Float types go through the Int32 branch in
                //      checksum; here we request Byte/Float32/UInt16 reads of
                //      a single line at varying offsets, exercising the same
                //      LERC tile decode under different outer callers).
                {
                    // Pick an output type driven by the fuzz bytes so the
                    // fuzzer can flip which GDALCopyWords/decode combination
                    // runs.  Do NOT clamp to the native type.
                    GDALDataType aeTypes[] = {
                        GDT_Byte, GDT_UInt16, GDT_Int16,
                        GDT_Int32, GDT_UInt32, GDT_Float32, GDT_Float64
                    };
                    unsigned sel = (size > 0) ? data[size - 1] : 0;
                    GDALDataType eReq = aeTypes[sel % 7];
                    int nTypeSize = GDALGetDataTypeSizeBytes(eReq);
                    if (nTypeSize <= 0) nTypeSize = 1;

                    // One scanline buffer.
                    size_t bufBytes = static_cast<size_t>(nWX) * nTypeSize;
                    if (bufBytes > 0 && bufBytes <= (16u * 1024u * 1024u))
                    {
                        void* pLine = VSIMalloc(bufBytes);
                        if (pLine)
                        {
                            for (int iLine = 0; iLine < nWY; iLine++)
                            {
                                CPLErr eErr;
                                try {
                                    eErr = GDALRasterIO(
                                        hBand, GF_Read,
                                        0, iLine, nWX, 1,
                                        pLine, nWX, 1,
                                        eReq, 0, 0 );
                                } catch (...) {
                                    eErr = CE_Failure;
                                }
                                if (eErr != CE_None)
                                    break;
                            }
                            VSIFree(pLine);
                        }
                    }
                }

                // ---- EXPLORE 2: a block-aligned multi-row read that keeps
                //      the packed-fast-path in GDALRasterBand::IRasterIO
                //      (nBlockXSize == GetXSize()), forcing GetLockedBlockRef
                //      on each block row and thus repeated LERC tile decodes
                //      of the same page cache at the native type.
                {
                    GDALDataType eNative = GDALGetRasterDataType(hBand);
                    int nNSize = GDALGetDataTypeSizeBytes(eNative);
                    if (nNSize <= 0) nNSize = 1;
                    size_t bufBytes =
                        static_cast<size_t>(nWX) * nWY * nNSize;
                    if (bufBytes > 0 && bufBytes <= (16u * 1024u * 1024u))
                    {
                        void* pAll = VSIMalloc(bufBytes);
                        if (pAll)
                        {
                            try {
                                GDALRasterIO(
                                    hBand, GF_Read,
                                    0, 0, nWX, nWY,
                                    pAll, nWX, nWY,
                                    eNative, 0, 0 );
                            } catch (...) {
                                // swallow
                            }
                            VSIFree(pAll);
                        }
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    // Clean up the in-memory file we created (library no longer owns it).
    VSIUnlink(MEM_FILENAME);

    return 0;
}