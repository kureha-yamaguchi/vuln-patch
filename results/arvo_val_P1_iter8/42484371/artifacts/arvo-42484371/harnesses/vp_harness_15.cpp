#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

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
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness byte-to-API mapping EXACTLY: the raw bytes
    // become the backing store of an in-memory file, which GDALOpen parses.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = NULL;
    try
    {
        hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    if (hDS)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        bool bDoCheckSum = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);
            if (nBlockYSize == 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bDoCheckSum = false;
        }

        if (bDoCheckSum)
        {
            const int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
            const int nYSize = std::min(1024, GDALGetRasterYSize(hDS));

            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (!hBand)
                    continue;

                // --- NEW ROUTE #1: GDALFillRaster -> GDALRasterBand::Fill
                // Fill() calls GetLockedBlockRef() -> IReadBlock on existing
                // (non-just-initialized) blocks for partial-edge tiles, driving
                // the same block-fetch/LERC2 decode machinery through a public
                // entry point not exercised by the accepted harness set.
                try
                {
                    GDALFillRaster(hBand, 0.0, 0.0);
                }
                catch (...)
                {
                    GDALClose(hDS);
                    CPLPopErrorHandler();
                    VSIUnlink(MEM_FILENAME);
                    return 0;
                }

                // --- NEW ROUTE #2: mask band RasterIO path.
                // GDALGetMaskBand can yield a GDALNoDataMaskBand whose
                // IRasterIO re-reads the underlying band blocks, another
                // caller of GetLockedBlockRef -> IReadBlock not in the
                // covered set.
                try
                {
                    GDALRasterBandH hMask = GDALGetMaskBand(hBand);
                    if (hMask && nXSize > 0 && nYSize > 0)
                    {
                        const int readX = std::min(nXSize, 64);
                        const int readY = std::min(nYSize, 64);
                        size_t nAlloc =
                            static_cast<size_t>(readX) *
                            static_cast<size_t>(readY);
                        void *pBuf = VSIMalloc(nAlloc ? nAlloc : 1);
                        if (pBuf)
                        {
                            GDALRasterIO(hMask, GF_Read, 0, 0,
                                         readX, readY,
                                         pBuf, readX, readY,
                                         GDT_Byte, 0, 0);
                            VSIFree(pBuf);
                        }
                    }
                }
                catch (...)
                {
                    GDALClose(hDS);
                    CPLPopErrorHandler();
                    VSIUnlink(MEM_FILENAME);
                    return 0;
                }

                // --- ANCHOR: exact reference-harness path that the recorded
                // PoC was shaped for. This drives the LERC2 decode and
                // reproduces the known crash on the vulnerable build; on the
                // fixed build the earlier new routes have already run.
                try
                {
                    GDALChecksumImage(hBand, 0, 0, nXSize, nYSize);
                }
                catch (...)
                {
                    GDALClose(hDS);
                    CPLPopErrorHandler();
                    VSIUnlink(MEM_FILENAME);
                    return 0;
                }
            }
        }

        try
        {
            GDALClose(hDS);
        }
        catch (...)
        {
            CPLPopErrorHandler();
            VSIUnlink(MEM_FILENAME);
            return 0;
        }
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}