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

static void EnsureInit()
{
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 4)
        return 0;

    // The PoC is a raw LERC2 blob ("Lerc2 Cnt..."). The MRF LERC band
    // decompresses the data-file content through LERC_Band::Decompress ->
    // Lerc2::Decode -> ReadTiles -> ReadTile. We place the fuzz bytes
    // UNMODIFIED as the MRF data file so the LERC2 header is parsed exactly
    // as the reference harness feeds it, and we control the MRF container
    // geometry (pagesize / raster size / datatype) from a few carved bytes
    // so the embedded LERC header geometry and the MRF geometry can disagree
    // (sibling hypothesis H5).

    // Carve container geometry from the first bytes without consuming them
    // from the blob: the MRF XML is a separate buffer; the blob itself is
    // passed through intact as the data file.
    unsigned b0 = data[0];
    unsigned b1 = data[1];
    unsigned b2 = data[2];
    unsigned b3 = data[3];

    // Geometry values spanning the full range the fuzzer can reach.
    int rasterX = (int)(1 + (b0 & 0x7f));        // 1..128
    int rasterY = (int)(1 + (b1 & 0x7f));        // 1..128
    int pageX   = (int)(1 + (b2 & 0x7f));        // 1..128
    int pageY   = (int)(1 + (b3 & 0x7f));        // 1..128

    // data type index chosen from a couple of bits; keep Byte dominant so the
    // PoC (Byte LERC2) stays reachable, but allow wider types to explore H5.
    static const char* dtNames[] = { "Byte", "UInt16", "Int16",
                                     "Int32", "UInt32", "Float32" };
    const char* dtName = dtNames[(b0 >> 5) % 6];

    // The LERC2 data blob written out as the MRF data file.
    const char* dataFile = "/vsimem/h5_mrf.lrc";
    const char* mrfFile  = "/vsimem/h5_mrf.mrf";
    const char* idxFile  = "/vsimem/h5_mrf.idx";

    // Write the raw fuzz bytes unmodified as the LERC data tile.
    {
        VSILFILE* fp = VSIFileFromMemBuffer(
            dataFile,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            static_cast<vsi_l_offset>(size), FALSE);
        if (fp)
            VSIFCloseL(fp);
    }

    // Build the MRF index: one tile pointing at offset 0, size = blob size.
    // MRF index entries are 16 bytes: big-endian 8-byte offset, 8-byte size.
    {
        unsigned char idx[16];
        memset(idx, 0, sizeof(idx));
        // offset = 0
        // size = size (big-endian in low 8 bytes)
        unsigned long long sz = (unsigned long long)size;
        for (int i = 0; i < 8; i++)
            idx[8 + i] = (unsigned char)((sz >> (8 * (7 - i))) & 0xff);
        VSILFILE* ifp = VSIFOpenL(idxFile, "wb");
        if (ifp) {
            VSIFWriteL(idx, 1, sizeof(idx), ifp);
            VSIFCloseL(ifp);
        }
    }

    // Build the MRF XML header. Keep the container geometry independent from
    // the embedded LERC header geometry.
    {
        char xml[1024];
        snprintf(xml, sizeof(xml),
            "<MRF_META>"
              "<Raster>"
                "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
                "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
                "<Compression>LERC</Compression>"
                "<DataType>%s</DataType>"
                "<DataFile>%s</DataFile>"
                "<IndexFile>%s</IndexFile>"
              "</Raster>"
            "</MRF_META>",
            rasterX, rasterY, pageX, pageY, dtName, dataFile, idxFile);

        size_t xmlLen = strlen(xml);
        // Copy into a heap buffer owned by the memfile (FALSE = don't take
        // ownership, so we must keep it alive until after GDALClose). We give
        // ownership to VSI (TRUE) so the buffer lifetime matches the memfile.
        GByte* xmlBuf = reinterpret_cast<GByte*>(CPLMalloc(xmlLen));
        memcpy(xmlBuf, xml, xmlLen);
        VSILFILE* mfp = VSIFileFromMemBuffer(
            mrfFile, xmlBuf, static_cast<vsi_l_offset>(xmlLen), TRUE);
        if (mfp)
            VSIFCloseL(mfp);
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(mrfFile, GA_ReadOnly);
    if (hDS) {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand) {
                int xs = GDALGetRasterXSize(hDS);
                int ys = GDALGetRasterYSize(hDS);
                if (xs > 0 && ys > 0) {
                    int cxs = xs < 1024 ? xs : 1024;
                    int cys = ys < 1024 ? ys : 1024;

                    // New route into GetLockedBlockRef/IReadBlock ->
                    // LERC_Band::Decompress -> Lerc2::Decode -> ReadTile,
                    // via GDALChecksumImage (drives the full block read).
                    GDALChecksumImage(hBand, 0, 0, cxs, cys);

                    // Additional route not used by prior harnesses:
                    // ComputeRasterMinMax also pulls blocks through
                    // GetLockedBlockRef -> IReadBlock into the same decode.
                    double adfMinMax[2];
                    GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(mrfFile);
    VSIUnlink(idxFile);
    VSIUnlink(dataFile);

    return 0;
}