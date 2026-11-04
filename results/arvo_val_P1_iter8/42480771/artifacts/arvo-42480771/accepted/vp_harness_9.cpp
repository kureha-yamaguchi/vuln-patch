#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

#define MEM_FILENAME "/vsimem/grib_h7_loaddata.grb2"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // The GRIB2 container the library takes: it must begin with "GRIB".
    // Rather than hard-coding the PoC bytes, we build a minimal container
    // header in the harness and splice the fuzz bytes into the body. But to
    // keep the recorded PoC a valid seed (it already begins with "GRIB..."),
    // we pass (data,size) through verbatim when it already looks like a GRIB
    // message, and otherwise prepend the fixed magic so the fuzzer still lands
    // in the GRIB dialect.
    if (size < 1)
        return 0;

    GByte *pabyBuf = nullptr;
    size_t nBufLen = 0;

    const bool looksGrib = (size >= 4 && memcmp(data, "GRIB", 4) == 0);

    if (looksGrib)
    {
        pabyBuf = reinterpret_cast<GByte *>(VSIMalloc(size ? size : 1));
        if (!pabyBuf)
            return 0;
        memcpy(pabyBuf, data, size);
        nBufLen = size;
    }
    else
    {
        // Emit the fixed GRIB2 magic/version header so the GRIB driver takes
        // this branch, then splice the fuzz bytes in as the message body.
        // Header: "GRIB" + 2 reserved + discipline(1) + edition(2).
        static const unsigned char kHdr[8] = {
            0x47, 0x52, 0x49, 0x42, 0x00, 0x00, 0x00, 0x02
        };
        nBufLen = size + sizeof(kHdr);
        pabyBuf = reinterpret_cast<GByte *>(VSIMalloc(nBufLen));
        if (!pabyBuf)
            return 0;
        memcpy(pabyBuf, kHdr, sizeof(kHdr));
        memcpy(pabyBuf + sizeof(kHdr), data, size);
    }

    // Hand the buffer to GDAL's in-memory filesystem; GDAL owns it (FALSE =>
    // it will free on VSIUnlink since we... actually keep ownership: pass
    // FALSE so GDAL does not take ownership, we free pabyBuf ourselves after
    // unlinking).
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME, pabyBuf, static_cast<vsi_l_offset>(nBufLen), FALSE);
    if (!fp)
    {
        VSIFree(pabyBuf);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try
    {
        // Open read-only, GRIB-driver only when possible, but allow all so the
        // GRIB path is chosen based on content.
        hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_READONLY,
                         nullptr, nullptr, nullptr);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        VSIFree(pabyBuf);
        return 0;
    }

    if (hDS)
    {
        try
        {
            const int nBands = GDALGetRasterCount(hDS);
            // Drive LoadData via the block-read route (IReadBlock ->
            // GRIBRasterBand::LoadData) for every band/subgrid. This is a
            // different entry path than generic RasterIO: GDALReadBlock goes
            // straight through the band's IReadBlock implementation, which for
            // GRIB calls LoadData, which calls ReadGribData -> ReadGrib2Record
            // -> unpk_grib2 -> g2_getfld -> gbits.
            for (int b = 1; b <= nBands; ++b)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand)
                    continue;

                int nBXSize = 0, nBYSize = 0;
                GDALGetBlockSize(hBand, &nBXSize, &nBYSize);

                const int nXBlocks =
                    (nBXSize > 0)
                        ? (GDALGetRasterBandXSize(hBand) + nBXSize - 1) / nBXSize
                        : 0;
                const int nYBlocks =
                    (nBYSize > 0)
                        ? (GDALGetRasterBandYSize(hBand) + nBYSize - 1) / nBYSize
                        : 0;

                if (nBXSize <= 0 || nBYSize <= 0)
                    continue;

                // Guard against absurd block counts so we stay fast.
                if (static_cast<int64_t>(nXBlocks) * nYBlocks > 4096)
                    continue;

                // Allocate a scratch block buffer sized for the band data type.
                const GDALDataType eDT = GDALGetRasterDataType(hBand);
                const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if (nDTSize <= 0)
                    continue;
                const size_t nBlockBytes =
                    static_cast<size_t>(nBXSize) * nBYSize * nDTSize;
                if (nBlockBytes == 0 || nBlockBytes > (64u << 20))
                    continue;

                void *pBlock = VSIMalloc(nBlockBytes);
                if (!pBlock)
                    continue;

                for (int by = 0; by < nYBlocks; ++by)
                {
                    for (int bx = 0; bx < nXBlocks; ++bx)
                    {
                        // This is the distinct route: block-level read which
                        // dispatches to GRIBRasterBand::IReadBlock -> LoadData.
                        CPLErr err =
                            GDALReadBlock(hBand, bx, by, pBlock);
                        (void)err;
                    }
                }

                VSIFree(pBlock);
            }

            // Also exercise the generic FlushCache / and a single RasterIO on
            // the full extent for band 1 to drive LoadData a second time
            // (re-entrant use), so the fuzzer can explore subgrid state.
            if (nBands >= 1)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
                if (hBand)
                {
                    const int nXS = GDALGetRasterBandXSize(hBand);
                    const int nYS = GDALGetRasterBandYSize(hBand);
                    if (nXS > 0 && nYS > 0 &&
                        static_cast<int64_t>(nXS) * nYS <= (1 << 20))
                    {
                        const int nReadX = (nXS > 256) ? 256 : nXS;
                        const int nReadY = (nYS > 256) ? 256 : nYS;
                        size_t nOut =
                            static_cast<size_t>(nReadX) * nReadY * sizeof(double);
                        double *pBuf =
                            reinterpret_cast<double *>(VSIMalloc(nOut));
                        if (pBuf)
                        {
                            CPLErr err = GDALRasterIO(
                                hBand, GF_Read, 0, 0, nReadX, nReadY, pBuf,
                                nReadX, nReadY, GDT_Float64, 0, 0);
                            (void)err;
                            VSIFree(pBuf);
                        }
                    }
                }
            }
        }
        catch (...)
        {
            try { GDALClose(hDS); } catch (...) {}
            CPLPopErrorHandler();
            VSIUnlink(MEM_FILENAME);
            VSIFree(pabyBuf);
            return 0;
        }

        try { GDALClose(hDS); } catch (...) {}
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    VSIFree(pabyBuf);
    return 0;
}