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
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Anchor: same bytes-to-API mapping as the reference harness. The PoC is a
    // FUZZER_FRIENDLY_ARCHIVE containing an "in" member that is the crafted
    // TIFF. We mount the whole blob as the archive and open /vsitar/.../in.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hDS == nullptr )
    {
        // Fall back to opening the raw blob as a TIFF directly, so mutations
        // that drop the archive wrapper still drive the TIFF parser.
        VSILFILE* fp2 = VSIFileFromMemBuffer(
            "/vsimem/raw.tif",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            static_cast<vsi_l_offset>(size), FALSE );
        if( fp2 != nullptr )
            VSIFCloseL(fp2);
        hDS = GDALOpen( "/vsimem/raw.tif", GA_ReadOnly );
    }

    if( hDS != nullptr )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
        const int nBands = poDS->GetRasterCount();
        const int nXSize = poDS->GetRasterXSize();
        const int nYSize = poDS->GetRasterYSize();

        if( nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            // Carve block-coordinate seeds from the tail of the input so the
            // fuzzer controls which block index is queried. We explicitly do
            // NOT clamp these to in-range values: the whole point of H3 is to
            // name a block id whose nBlockId may exceed the allocated strip
            // arrays, violating IsBlockAvailable's size assumption via the
            // GetMetadataItem("BLOCK_OFFSET_x_y","TIFF") route.
            unsigned u0 = 0, u1 = 0, u2 = 0, u3 = 0;
            if( size >= 4 )
            {
                u0 = data[size - 1];
                u1 = data[size - 2];
                u2 = data[size - 3];
                u3 = data[size - 4];
            }

            // Limit the band loop to keep per-input work small/fast.
            int nBandsToProbe = nBands;
            if( nBandsToProbe > 4 )
                nBandsToProbe = 4;

            for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == nullptr )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poBand->GetBlockSize(&nBXSize, &nBYSize);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                // Candidate block grid coordinates: a mix of fuzzer-chosen
                // values (unbounded) and a couple of in-range-ish ones so that
                // the deferred-strile branch definitely gets hammered. Each
                // GetMetadataItem("BLOCK_OFFSET_x_y","TIFF") call reaches
                // GTiffRasterBand::GetMetadataItem -> IsBlockAvailable with
                // nBlockId = x + y * nBlocksPerRow (+ band offset in
                // PLANARCONFIG_SEPARATE), indexing the possibly undersized
                // td_stripoffset/td_stripbytecount arrays.
                const int nBlocksPerRow =
                    (nXSize + nBXSize - 1) / nBXSize;
                const int nBlocksPerCol =
                    (nYSize + nBYSize - 1) / nBYSize;

                int cx[6];
                int cy[6];
                cx[0] = static_cast<int>(u0);
                cy[0] = static_cast<int>(u1);
                cx[1] = static_cast<int>((u0 << 8) | u2);
                cy[1] = static_cast<int>((u1 << 8) | u3);
                cx[2] = nBlocksPerRow > 0 ? nBlocksPerRow - 1 : 0;
                cy[2] = nBlocksPerCol > 0 ? nBlocksPerCol - 1 : 0;
                cx[3] = nBlocksPerRow;            // one past the last column
                cy[3] = nBlocksPerCol;            // one past the last row
                cx[4] = 0;
                cy[4] = 0;
                cx[5] = static_cast<int>(u2 + u3);
                cy[5] = static_cast<int>(u0 + u1);

                for( int i = 0; i < 6; ++i )
                {
                    int x = cx[i];
                    int y = cy[i];
                    // GTiffRasterBand::GetMetadataItem parses only
                    // non-negative coordinates; feed those it will accept.
                    if( x < 0 ) x = -x;
                    if( y < 0 ) y = -y;

                    char szName[64];

                    snprintf(szName, sizeof(szName),
                             "BLOCK_OFFSET_%d_%d", x, y);
                    const char* v1 = poBand->GetMetadataItem(szName, "TIFF");
                    (void)v1;

                    snprintf(szName, sizeof(szName),
                             "BLOCK_SIZE_%d_%d", x, y);
                    const char* v2 = poBand->GetMetadataItem(szName, "TIFF");
                    (void)v2;
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/raw.tif");

    return 0;
}