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

// H3: route into GTiffDataset::IsBlockAvailable via
// GTiffRasterBand::GetMetadataItem("BLOCK_OFFSET_x_y" / "BLOCK_SIZE_x_y","TIFF")
//
// The reference harness opens "/vsitar//vsimem/test.tar/in" from the
// FUZZER_FRIENDLY_ARCHIVE blob and drives GDALTranslate. We keep that exact
// bytes-to-API mapping (the whole (data,size) becomes the tar buffer, the "in"
// member inside is the crafted TIFF), but instead of translating we open the
// source dataset directly and interrogate the band metadata domain "TIFF",
// which calls IsBlockAvailable(nBlockId) with a block id we carve from the
// fuzz bytes. That indexes the possibly-undersized deferred-strile arrays
// through a path the CreateCopy fix did not cover.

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

    if( size < 4 )
        return 0;

    // Carve two block-index selectors from the LAST bytes of the input so the
    // leading bytes (which the reference PoC shapes into the tar/TIFF header)
    // are preserved for libFuzzer's mutations of the recorded seed. Give the
    // fuzzer the whole range: block ids are NOT clamped to the real strip count,
    // which is precisely the undersized-array assumption we want to violate.
    uint32_t sel_x =
        (uint32_t)data[size - 1] |
        ((uint32_t)data[size - 2] << 8);
    uint32_t sel_y =
        (uint32_t)data[size - 3] |
        ((uint32_t)data[size - 4] << 8);

    // Keep the same mapping as the reference harness: the whole buffer is the
    // FUZZER_FRIENDLY_ARCHIVE tar image in /vsimem, the source raster is "in".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if( hDS != nullptr )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
        const int nBands = poDS->GetRasterCount();
        const int nXSize = poDS->GetRasterXSize();
        const int nYSize = poDS->GetRasterYSize();

        if( nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            GDALRasterBand* poBand = poDS->GetRasterBand(1);
            if( poBand != nullptr )
            {
                const int nBlockXSize0 =
                    (poBand->GetXSize() > 0) ? poBand->GetXSize() : 1;
                const int nBlockYSize0 =
                    (poBand->GetYSize() > 0) ? poBand->GetYSize() : 1;
                int nBXS = 0, nBYS = 0;
                poBand->GetBlockSize(&nBXS, &nBYS);
                if( nBXS <= 0 ) nBXS = nBlockXSize0;
                if( nBYS <= 0 ) nBYS = nBlockYSize0;

                const int nBlocksPerRow = (nXSize + nBXS - 1) / nBXS;
                const int nBlocksPerCol = (nYSize + nBYS - 1) / nBYS;

                // Query a few in-range and deliberately out-of-range block
                // coordinates. The "TIFF" domain BLOCK_OFFSET_x_y /
                // BLOCK_SIZE_x_y items route through IsBlockAvailable with the
                // fuzzer-chosen indices, exercising the undersized strip array
                // path directly (no CreateCopy / CopyWholeRaster involved).
                int xs[3];
                int ys[3];
                xs[0] = (nBlocksPerRow > 0) ? (int)(sel_x % (uint32_t)(nBlocksPerRow + 1)) : 0;
                ys[0] = (nBlocksPerCol > 0) ? (int)(sel_y % (uint32_t)(nBlocksPerCol + 1)) : 0;
                // Fuzzer-controlled, unclamped indices.
                xs[1] = (int)(sel_x & 0x7fffffff);
                ys[1] = (int)(sel_y & 0x7fffffff);
                // Just past the nominal last block.
                xs[2] = nBlocksPerRow;
                ys[2] = nBlocksPerCol;

                for( int i = 0; i < 3; ++i )
                {
                    char szName[64];

                    snprintf(szName, sizeof(szName),
                             "BLOCK_OFFSET_%d_%d", xs[i], ys[i]);
                    const char* pszVal =
                        poBand->GetMetadataItem(szName, "TIFF");
                    (void)pszVal;

                    snprintf(szName, sizeof(szName),
                             "BLOCK_SIZE_%d_%d", xs[i], ys[i]);
                    pszVal = poBand->GetMetadataItem(szName, "TIFF");
                    (void)pszVal;
                }

                // Also exercise the last band's metadata (planar-separate
                // indexing adds (nBand-1)*nBlocksPerBand to the block id,
                // another way to push nBlockId beyond the allocated arrays).
                if( nBands > 1 )
                {
                    GDALRasterBand* poLast = poDS->GetRasterBand(nBands);
                    if( poLast != nullptr )
                    {
                        char szName[64];
                        snprintf(szName, sizeof(szName),
                                 "BLOCK_OFFSET_%d_%d", xs[1], ys[1]);
                        (void)poLast->GetMetadataItem(szName, "TIFF");
                        snprintf(szName, sizeof(szName),
                                 "BLOCK_SIZE_%d_%d", xs[1], ys[1]);
                        (void)poLast->GetMetadataItem(szName, "TIFF");
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}