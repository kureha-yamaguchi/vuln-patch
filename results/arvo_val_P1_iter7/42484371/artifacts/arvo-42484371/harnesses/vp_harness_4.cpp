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

// Build a little-endian 32-bit index record (offset, size) as MRF expects:
// MRF .idx is big-endian 64-bit offset followed by big-endian 64-bit size.
static void PutBE64(unsigned char *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (unsigned char)((v >> (8 * (7 - i))) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 8)
        return 0;

    // Carve a few controlling bytes for the MRF page geometry, then treat the
    // whole (data,size) as the LERC2 tile payload the library will decode.
    // Keep geometry small & bounded so the block buffer alloc is tiny and fast,
    // but let the fuzzer vary it a little to explore mismatches.
    unsigned int px = 1 + (data[0] & 0x1f);   // 1..32
    unsigned int py = 1 + (data[1] & 0x1f);   // 1..32

    // The tile payload is the full fuzz buffer. The LERC2 header inside it
    // (magic "Lerc2 ...") is what drives Decode -> ReadTiles -> ReadTile.
    const unsigned char *payload = data;
    size_t payload_size = size;

    const char *base = "/vsimem/h2";
    char fn_mrf[64], fn_dat[64], fn_idx[64];
    snprintf(fn_mrf, sizeof(fn_mrf), "%s.mrf", base);
    snprintf(fn_dat, sizeof(fn_dat), "%s.lrc", base);
    snprintf(fn_idx, sizeof(fn_idx), "%s.idx", base);

    // --- Write the data file: just the tile payload at offset 0 ---
    {
        VSILFILE *fp = VSIFOpenL(fn_dat, "wb");
        if (!fp) return 0;
        if (payload_size)
            VSIFWriteL(payload, 1, payload_size, fp);
        VSIFCloseL(fp);
    }

    // --- Write the index file: one tile (offset 0, size payload_size) ---
    {
        unsigned char rec[16];
        PutBE64(rec + 0, 0);                         // offset
        PutBE64(rec + 8, (uint64_t)payload_size);    // size
        VSILFILE *fp = VSIFOpenL(fn_idx, "wb");
        if (!fp)
        {
            VSIUnlink(fn_dat);
            return 0;
        }
        VSIFWriteL(rec, 1, sizeof(rec), fp);
        VSIFCloseL(fp);
    }

    // --- Write the .mrf XML header describing a single-tile LERC raster ---
    // One page covers the whole raster, so one block read triggers Decompress.
    {
        char xml[1024];
        snprintf(xml, sizeof(xml),
            "<MRF_META>"
              "<Raster>"
                "<Size x=\"%u\" y=\"%u\" c=\"1\"/>"
                "<PageSize x=\"%u\" y=\"%u\" c=\"1\"/>"
                "<Compression>LERC</Compression>"
                "<DataType>Byte</DataType>"
                "<DataValues NoData=\"0\"/>"
                "<DataFile>%s</DataFile>"
                "<IndexFile>%s</IndexFile>"
              "</Raster>"
              "<GeoTags>"
                "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%u\" maxy=\"%u\"/>"
              "</GeoTags>"
            "</MRF_META>",
            px, py, px, py, fn_dat, fn_idx, px, py);

        size_t xlen = strlen(xml);
        VSILFILE *fp = VSIFOpenL(fn_mrf, "wb");
        if (!fp)
        {
            VSIUnlink(fn_dat);
            VSIUnlink(fn_idx);
            return 0;
        }
        VSIFWriteL(xml, 1, xlen, fp);
        VSIFCloseL(fp);
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpenEx(fn_mrf, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  NULL, NULL, NULL);
    if (hDS)
    {
        const int nBands = std::min(4, GDALGetRasterCount(hDS));
        bool bDoCheckSum = true;

        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);
            if (nBlockYSize > 0 &&
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bDoCheckSum = false;
        }

        if (bDoCheckSum)
        {
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                // This drives GDALRasterIO -> IReadBlock -> LERC_Band::Decompress
                // -> Lerc2::Decode -> ReadTiles -> ReadTile (the H2 target site).
                GDALChecksumImage(hBand, 0, 0,
                                  std::min(1024, GDALGetRasterXSize(hDS)),
                                  std::min(1024, GDALGetRasterYSize(hDS)));
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(fn_mrf);
    VSIUnlink(fn_dat);
    VSIUnlink(fn_idx);

    return 0;
}