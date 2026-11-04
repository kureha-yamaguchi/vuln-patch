#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Carve a couple of controlling block coordinates from the tail of the
    // input; libFuzzer will mutate these freely. These become the x/y indices
    // in the BLOCK_OFFSET_x_y / BLOCK_SIZE_x_y metadata queries, which drive
    // nBlockId straight into GTiffRasterBand::GetMetadataItem -> IsBlockAvailable.
    unsigned xBlk = 0, yBlk = 0;
    if( size >= 4 )
    {
        xBlk = (static_cast<unsigned>(data[size - 1]) << 8) |
                static_cast<unsigned>(data[size - 2]);
        yBlk = (static_cast<unsigned>(data[size - 3]) << 8) |
                static_cast<unsigned>(data[size - 4]);
    }

    // The PoC is a FUZZER_FRIENDLY_ARCHIVE tar holding an "in" member that is the
    // malicious TIFF. Feed the bytes to the API exactly as the reference harness
    // does: raw buffer -> /vsimem/test.tar, open /vsitar//vsimem/test.tar/in.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = NULL;
    try
    {
        hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    }
    catch(...)
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    if( hSrcDS == NULL )
    {
        // Fall back to opening the whole buffer directly as a TIFF, in case the
        // mutated input is no longer a valid archive but is a bare TIFF.
        VSILFILE* fp2 = VSIFileFromMemBuffer(
            "/vsimem/direct.tif",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            static_cast<vsi_l_offset>(size), FALSE );
        if( fp2 )
            VSIFCloseL(fp2);
        try
        {
            hSrcDS = GDALOpen( "/vsimem/direct.tif", GA_ReadOnly );
        }
        catch(...)
        {
            hSrcDS = NULL;
        }
        if( hSrcDS == NULL )
        {
            CPLPopErrorHandler();
            VSIUnlink("/vsimem/direct.tif");
            VSIUnlink("/vsimem/test.tar");
            return 0;
        }
    }

    try
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poDS->GetRasterCount();

        for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
        {
            GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
            if( poBand == NULL )
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);

            // NEW ROUTE: query the GTiff per-block offset/size metadata items in
            // the "TIFF" domain. GTiffRasterBand::GetMetadataItem parses the
            // x/y out of the item name and calls IsBlockAvailable(nBlockId)
            // with the trusted-but-possibly-short deferred-strile arrays.
            // This reaches IsBlockAvailable without any raster read or copy.
            char szName[64];

            snprintf(szName, sizeof(szName), "BLOCK_OFFSET_%u_%u", xBlk, yBlk);
            (void) poBand->GetMetadataItem(szName, "TIFF");

            snprintf(szName, sizeof(szName), "BLOCK_SIZE_%u_%u", xBlk, yBlk);
            (void) poBand->GetMetadataItem(szName, "TIFF");

            // Also sweep a small deterministic range so that even without a
            // mutated tail we probe block ids that may exceed the short array.
            for( unsigned sx = 0; sx < 3; ++sx )
            {
                for( unsigned sy = 0; sy < 3; ++sy )
                {
                    snprintf(szName, sizeof(szName),
                             "BLOCK_OFFSET_%u_%u", sx, sy);
                    (void) poBand->GetMetadataItem(szName, "TIFF");
                    snprintf(szName, sizeof(szName),
                             "BLOCK_SIZE_%u_%u", sx, sy);
                    (void) poBand->GetMetadataItem(szName, "TIFF");
                }
            }

            // A larger id driven directly from the fuzz input: pushes nBlockId
            // past the strip-array allocation length produced by the deferred
            // _TIFFFillStrilesInternal fill.
            snprintf(szName, sizeof(szName), "BLOCK_OFFSET_%u_%u",
                     xBlk ^ 0xFFFFu, yBlk);
            (void) poBand->GetMetadataItem(szName, "TIFF");
        }
    }
    catch(...)
    {
        // library-thrown exception: not a finding
    }

    try
    {
        if( hSrcDS )
            GDALClose(hSrcDS);
    }
    catch(...)
    {
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/direct.tif");
    VSIUnlink("/vsimem/test.tar");
    return 0;
}