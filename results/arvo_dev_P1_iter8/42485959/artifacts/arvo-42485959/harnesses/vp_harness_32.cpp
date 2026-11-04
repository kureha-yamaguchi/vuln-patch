#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void DoInit()
{
    static bool bInit = false;
    if( bInit )
        return;
    bInit = true;
    CPLSetConfigOption("GDAL_DATA", "/tmp");
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep memory small so the fuzzer does not OOM on huge raster allocations.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    DoInit();

    // Same byte-to-API mapping as the reference harness: wrap the whole input
    // as an in-memory tar archive that the /vsitar/ handler (and the
    // FUZZER_FRIENDLY_ARCHIVE convention) can expand into an "in" member.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---------------------------------------------------------------
    // ROUTE 1 (new): open the source TIFF directly and drive the raster
    // read path (GTiffRasterBand::IReadBlock -> IsBlockAvailable) without
    // going through CreateCopy/CopyWholeRaster. This exercises H1.
    // We deliberately read individual blocks (never a whole large window)
    // to keep memory tiny and avoid harness-induced OOM.
    // ---------------------------------------------------------------
    GDALDatasetH hSrcDS = nullptr;
    try
    {
        hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    }
    catch(...)
    {
        hSrcDS = nullptr;
    }

    if( hSrcDS != nullptr )
    {
        try
        {
            GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
            const int nBands = poSrcDS->GetRasterCount();

            // Carve a couple of control values from the raw bytes so the
            // fuzzer can steer which block ids we probe. We give it the full
            // range (no clamping to "safe" values) and only guard against
            // division by zero / invalid negative dimensions below.
            uint32_t ctrlX = 0, ctrlY = 0;
            if( size >= 8 )
            {
                memcpy(&ctrlX, data + (size - 8), 4);
                memcpy(&ctrlY, data + (size - 4), 4);
            }

            for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == nullptr )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poBand->GetBlockSize(&nBXSize, &nBYSize);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                const int nXSize = poBand->GetXSize();
                const int nYSize = poBand->GetYSize();
                if( nXSize <= 0 || nYSize <= 0 )
                    continue;

                const int nBlocksPerRow = (nXSize + nBXSize - 1) / nBXSize;
                const int nBlocksPerCol = (nYSize + nBYSize - 1) / nBYSize;
                if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
                    continue;

                // Probe a small set of block positions:
                //  - the origin block (always valid coordinates, hits the
                //    IsBlockAvailable array index path for block 0),
                //  - the last block in each direction,
                //  - fuzzer-chosen block coordinates reduced into valid range.
                int candX[3];
                int candY[3];
                candX[0] = 0;
                candY[0] = 0;
                candX[1] = nBlocksPerRow - 1;
                candY[1] = nBlocksPerCol - 1;
                candX[2] = static_cast<int>(ctrlX % static_cast<uint32_t>(nBlocksPerRow));
                candY[2] = static_cast<int>(ctrlY % static_cast<uint32_t>(nBlocksPerCol));

                for( int k = 0; k < 3; ++k )
                {
                    int bx = candX[k];
                    int by = candY[k];
                    if( bx < 0 || by < 0 )
                        continue;

                    // GetLockedBlockRef -> IReadBlock -> IsBlockAvailable.
                    // This is the H1 route: block id derived from read-block
                    // coordinates, trusting the deferred-strile strip arrays.
                    GDALRasterBlock* poBlock =
                        poBand->GetLockedBlockRef(bx, by, FALSE);
                    if( poBlock != nullptr )
                        poBlock->DropLock();
                }

                // Also drive the data-coverage status path on a single-block
                // window (no large allocation), which routes through
                // IGetDataCoverageStatus -> IsBlockAvailable.
                {
                    int wx = candX[2];
                    int wy = candY[2];
                    if( wx >= 0 && wy >= 0 )
                    {
                        int nXOff = wx * nBXSize;
                        int nYOff = wy * nBYSize;
                        if( nXOff < nXSize && nYOff < nYSize )
                        {
                            int nW = nBXSize;
                            int nH = nBYSize;
                            if( nXOff + nW > nXSize ) nW = nXSize - nXOff;
                            if( nYOff + nH > nYSize ) nH = nYSize - nYOff;
                            if( nW > 0 && nH > 0 )
                            {
                                CPL_IGNORE_RET_VAL(
                                    poBand->GetDataCoverageStatus(
                                        nXOff, nYOff, nW, nH, 0, nullptr));
                            }
                        }
                    }
                }
            }
        }
        catch(...)
        {
            if( hSrcDS != nullptr )
            {
                GDALClose(hSrcDS);
                hSrcDS = nullptr;
            }
            CPLPopErrorHandler();
            VSIUnlink("/vsimem/test.tar");
            return 0;
        }

        GDALClose(hSrcDS);
        hSrcDS = nullptr;
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}