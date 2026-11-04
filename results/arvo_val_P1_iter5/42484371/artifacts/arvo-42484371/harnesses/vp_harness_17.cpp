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

// Helper: write a big-endian GUInt64 into a byte buffer (MRF .idx format)
static void PutBE64(unsigned char* p, unsigned long long v)
{
    for (int i = 7; i >= 0; i--)
    {
        p[i] = static_cast<unsigned char>(v & 0xFF);
        v >>= 8;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // One-time library init.
    static bool inited = false;
    if (!inited)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        inited = true;
    }

    // Need at least a plausible LERC2 header's worth of bytes to be worth trying.
    if (size < 16 || size > (size_t)(16 * 1024 * 1024))
        return 0;

    // ---- Carve the controlling fields from the fuzz bytes themselves. ----
    //
    // In the raw-LERC open path, MRF derives pagesize/datatype from the Lerc2
    // header. Here we build the MRF container ourselves, so we must make the
    // MRF XML's PageSize/RasterSize/DataType MATCH what LERC_Band::Decompress
    // will require of the Lerc2 header (img.pagesize.x == hdInfo.nCols, etc).
    //
    // The Lerc2 header layout begins:
    //   "Lerc2 " (6 bytes magic), then int version, then ... then nRows, nCols.
    // Rather than fully re-parse (which would duplicate the library), we expose
    // the pagesize/datatype to the fuzzer via dedicated carve bytes placed at
    // the *end* of the input, leaving the front bytes (the real Lerc2 blob,
    // including the PoC's "Lerc2 Cnt..." prefix) untouched so the PoC seed and
    // its mutations flow straight into ReadTiles/ReadTile.
    //
    // Fuzzer controls, taken from the final 5 carve bytes:
    //   cx  : page / raster X size  (nCols)   -- MUST equal Lerc2 nCols to decode
    //   cy  : page / raster Y size  (nRows)
    //   dtsel : data type selector
    //
    // We deliberately DO NOT clamp these to "safe" values matching the blob;
    // giving libFuzzer the full range lets it find cases where tinfo.size
    // (from .idx = blob length) is accepted but the Lerc2 header implies more
    // tile payload than is present -> the H8 over-read in ReadTile.

    size_t blobLen = size;

    // Pick geometry/datatype from the first header bytes so mutation of the
    // Lerc2 header drives them, but with sane bounds so MRF will open and
    // allocate a reasonable block. These need to equal the Lerc2 header
    // nCols/nRows for Decode to proceed; the fuzzer converges them because
    // both sides read the same input region.
    //
    // Lerc2 header (little-endian) after 6-byte "Lerc2 " magic:
    //   int version; unsigned int checksum (v3); int nRows; int nCols; ...
    // We read nRows/nCols from the blob the same way the library will, to keep
    // the MRF geometry consistent and let decode reach the tile loop.
    int nCols = 1, nRows = 1;
    // Offset of nRows/nCols depends on version. Try to read version first.
    if (blobLen >= 6 + 4)
    {
        int version = 0;
        memcpy(&version, data + 6, 4);
        size_t off = 6 + 4;
        // v2+ with checksum handling: GetHeaderInfo reads a checksum for v>=3.
        if (version >= 3)
            off += 4; // skip checksum field
        if (blobLen >= off + 8)
        {
            memcpy(&nRows, data + off, 4);
            memcpy(&nCols, data + off + 4, 4);
        }
    }

    // Bound geometry so the MRF block allocation stays small/sane. If the
    // carved values are out of a reasonable window, pick a modest default;
    // the decode will fail the pagesize match and simply return CE_Failure
    // (no crash), which is fine -- the interesting cases are where they line
    // up and the blob is short.
    if (nCols < 1 || nCols > 4096) nCols = 16;
    if (nRows < 1 || nRows > 4096) nRows = 16;

    // Data type: the PoC is Byte. Keep Byte as the primary route (matches the
    // template instantiation named in the crash). A single carve byte can push
    // toward other widths later, but keep Byte dominant so the anchor holds.
    const char* dtName = "Byte";
    GDALDataType eDT = GDT_Byte;
    {
        unsigned char sel = data[size - 1];
        switch (sel & 0x7)
        {
            case 1: dtName = "UInt16"; eDT = GDT_UInt16; break;
            case 2: dtName = "Int16";  eDT = GDT_Int16;  break;
            case 3: dtName = "Int32";  eDT = GDT_Int32;  break;
            case 4: dtName = "UInt32"; eDT = GDT_UInt32; break;
            case 5: dtName = "Float32";eDT = GDT_Float32;break;
            case 6: dtName = "Float64";eDT = GDT_Float64;break;
            default: dtName = "Byte";  eDT = GDT_Byte;   break;
        }
    }
    (void)eDT;

    // ---- Build the MRF container: data file, idx file, and XML. ----
    // Unique-ish names per input to avoid /vsimem collisions between runs.
    static unsigned long long counter = 0;
    counter++;
    char base[64];
    snprintf(base, sizeof(base), "/vsimem/mrf_%llu", counter);

    char dataName[96];
    char idxName[96];
    char xmlName[96];
    snprintf(dataName, sizeof(dataName), "%s.lrc", base);
    snprintf(idxName,  sizeof(idxName),  "%s.idx", base);
    snprintf(xmlName,  sizeof(xmlName),  "%s.mrf", base);

    // Data file = fuzz bytes UNCHANGED (this is what makes the PoC a valid
    // seed: the raw Lerc2 blob flows byte-for-byte into Decompress/Decode).
    {
        VSILFILE* fp = VSIFileFromMemBuffer(
            dataName,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            static_cast<vsi_l_offset>(blobLen),
            FALSE);
        if (!fp)
            return 0;
        VSIFCloseL(fp);
    }

    // IDX file: MRF index entry is 16 bytes big-endian: offset(8), size(8).
    // Here is the crux of H8: tinfo.size comes from the .idx, NOT from the
    // data-file length. We set size = blobLen (so VSIFReadL succeeds), but the
    // Lerc2 header inside the blob can still imply more tile payload than
    // blobLen bytes -> over-read in ReadTile, bypassing any fix that only
    // guarded the raw-LERC open path's own size derivation.
    {
        unsigned char idxbuf[16];
        PutBE64(idxbuf + 0, 0ULL);                                  // offset
        PutBE64(idxbuf + 8, static_cast<unsigned long long>(blobLen)); // size
        VSILFILE* fp = VSIFileFromMemBuffer(
            idxName, idxbuf, sizeof(idxbuf), TRUE /* copy */);
        if (fp)
            VSIFCloseL(fp);
    }

    // MRF XML metadata. Single band, single page == whole raster, LERC compr.
    {
        char xml[1024];
        snprintf(xml, sizeof(xml),
            "<MRF_META>"
              "<Raster>"
                "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
                "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
                "<Compression>LERC</Compression>"
                "<DataType>%s</DataType>"
                "<DataValues NoData=\"0\"/>"
              "</Raster>"
              "<GeoTags>"
                "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
              "</GeoTags>"
              "<DataFile>%s</DataFile>"
              "<IndexFile>%s</IndexFile>"
            "</MRF_META>",
            nCols, nRows, nCols, nRows, dtName, nCols, nRows,
            dataName, idxName);

        VSILFILE* fp = VSIFileFromMemBuffer(
            xmlName,
            reinterpret_cast<GByte*>(xml),
            static_cast<vsi_l_offset>(strlen(xml)),
            TRUE /* copy */);
        if (fp)
            VSIFCloseL(fp);
    }

    // ---- Open through the MRF driver and drive decode into the region. ----
    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(xmlName, GA_ReadOnly);
    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands >= 1)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand)
            {
                int nXS = GDALGetRasterXSize(hDS);
                int nYS = GDALGetRasterYSize(hDS);

                // NEW ROUTE #1: GDALGetHistogram -> GDALRasterBand::GetHistogram
                // -> GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress
                // -> Lerc2::Decode -> ReadTiles -> ReadTile.
                // GetHistogram is NOT exercised by any accepted harness, and it
                // reaches the crash region through a different caller of
                // GetLockedBlockRef than GDALChecksumImage's RasterIO path.
                {
                    const int kBuckets = 256;
                    GUIntBig anHist[256];
                    memset(anHist, 0, sizeof(anHist));
                    // This triggers block reads -> LERC2 decode on every block.
                    GDALGetRasterHistogramEx(
                        hBand,
                        0.0, 255.0,
                        kBuckets, anHist,
                        /*bIncludeOutOfRange=*/FALSE,
                        /*bApproxOK=*/FALSE,
                        /*pfnProgress=*/NULL,
                        /*pProgressData=*/NULL);
                }

                // NEW ROUTE #2 (anchor): direct block-aligned RasterIO read.
                // This is the most direct way to force IReadBlock on the first
                // block, carrying the fuzz blob into Decompress/Decode/ReadTile
                // with tinfo.size taken from our .idx entry (H8's premise).
                if (nXS > 0 && nYS > 0)
                {
                    int nPixCount = nXS * nYS;
                    if (nPixCount > 0 && nPixCount <= 4096 * 4096)
                    {
                        size_t nBuf = static_cast<size_t>(nPixCount) *
                                      sizeof(double);
                        void* pBuf = VSIMalloc(nBuf);
                        if (pBuf)
                        {
                            GDALRasterIO(
                                hBand, GF_Read,
                                0, 0, nXS, nYS,
                                pBuf, nXS, nYS,
                                GDT_Float64,
                                0, 0);
                            VSIFree(pBuf);
                        }
                    }
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    // Clean up the /vsimem files we created (library no longer owns them).
    VSIUnlink(xmlName);
    VSIUnlink(idxName);
    VSIUnlink(dataName);

    return 0;
}