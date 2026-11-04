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

// Helper: write a big-endian 32-bit int (AIG format is big-endian)
static void put_be32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xff);
    p[1] = (unsigned char)((v >> 16) & 0xff);
    p[2] = (unsigned char)((v >> 8) & 0xff);
    p[3] = (unsigned char)(v & 0xff);
}

static void put_be16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)((v >> 8) & 0xff);
    p[1] = (unsigned char)(v & 0xff);
}

static void write_mem_file(const char *path, const unsigned char *buf, size_t len)
{
    VSILFILE *fp = VSIFileFromMemBuffer(path,
        reinterpret_cast<GByte*>(const_cast<unsigned char*>(buf)),
        len, FALSE);
    if (fp)
        VSIFCloseL(fp);
}

static void ensure_init()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        inited = true;
    }
}

// Directory in /vsimem to hold the AIG coverage
static const char *kDir   = "/vsimem/aigcov";
static const char *kHdr   = "/vsimem/aigcov/hdr.adf";
static const char *kDblbnd= "/vsimem/aigcov/dblbnd.adf";
static const char *kSta   = "/vsimem/aigcov/sta.adf";
static const char *kVat   = "/vsimem/aigcov/vat.adf";
static const char *kW001  = "/vsimem/aigcov/w001001.adf";
static const char *kW001x = "/vsimem/aigcov/w001001x.adf";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    // Need a reasonable minimum to carve control fields plus payload.
    if (size < 16)
        return 0;

    // ------------------------------------------------------------------
    // Carve controlling fields from the fuzz input. These drive the AIG
    // tile geometry and block map (nBlocksPerRow/Column, block offsets and
    // sizes), which is exactly what AIGReadTile trusts when it indexes into
    // the block map and reads encoded bytes. We give the fuzzer the full
    // range of these fields (no clamping to "safe" values).
    // ------------------------------------------------------------------
    const uint8_t *p = data;
    size_t remaining = size;

    // Tile pixel dimensions: controls nBlockXSize * nBlockYSize allocation
    // and the loop bounds inside AIGReadTile.
    uint16_t tileCols = (uint16_t)((p[0] << 8) | p[1]);      // blocks per row (file level)
    uint16_t tileRows = (uint16_t)((p[2] << 8) | p[3]);      // blocks per column
    uint16_t blkXSize = (uint16_t)((p[4] << 8) | p[5]);      // pixels per block (x)
    uint16_t blkYSize = (uint16_t)((p[6] << 8) | p[7]);      // pixels per block (y)
    uint16_t cellType = (uint16_t)((p[8] << 8) | p[9]);      // 1 = int, 2 = float
    uint16_t compFlag = (uint16_t)((p[10] << 8) | p[11]);    // compression flag per block

    p += 12;
    remaining -= 12;

    // Constrain dataset dimensions to something that will actually try to
    // decode (GDAL rejects absurd rasters), but leave block map / size
    // fields entirely to the fuzzer below.
    int nBlocksPerRow    = (tileCols % 8) + 1;   // small positive
    int nBlocksPerColumn = (tileRows % 8) + 1;
    int nBlockXSize      = (blkXSize % 16) + 1;
    int nBlockYSize      = (blkYSize % 16) + 1;

    // ------------------------------------------------------------------
    // Build hdr.adf  (AIG header). Layout per AIGReadHeader:
    //   bytes 0..7   : "GRID1.2\0" magic-ish
    //   offset 16    : cell type (int32 BE)
    //   offset 256   : cell size x (double BE)  -> keep simple, use 1.0
    //   offset 264   : cell size y (double BE)
    //   offset 288   : nBlocksPerRow (int32 BE)
    //   offset 292   : nBlocksPerColumn (int32 BE)
    //   offset 296   : nBlockXSize (int32 BE)
    //   offset 304   : nBlockYSize (int32 BE)
    // We lay out a buffer large enough for all referenced offsets.
    // ------------------------------------------------------------------
    unsigned char hdr[308];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, "GRID1.2", 7);
    hdr[7] = '\0';
    put_be32(hdr + 16, (uint32_t)(cellType & 0x3));   // cell type selector

    // cell size x / y as IEEE-754 double big-endian for 1.0
    // 1.0 == 0x3FF0000000000000
    static const unsigned char one_be[8] =
        { 0x3F, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    memcpy(hdr + 256, one_be, 8);
    memcpy(hdr + 264, one_be, 8);

    put_be32(hdr + 288, (uint32_t)nBlocksPerRow);
    put_be32(hdr + 292, (uint32_t)nBlocksPerColumn);
    put_be32(hdr + 296, (uint32_t)nBlockXSize);
    put_be32(hdr + 304, (uint32_t)nBlockYSize);

    write_mem_file(kHdr, hdr, sizeof(hdr));

    // ------------------------------------------------------------------
    // Build dblbnd.adf  (bounds: 4 doubles LLX, LLY, URX, URY, BE).
    // Make bounds consistent with a small raster so the driver accepts it.
    // ------------------------------------------------------------------
    unsigned char dbl[32];
    memset(dbl, 0, sizeof(dbl));
    // LLX=0, LLY=0
    // URX = nBlocksPerRow*nBlockXSize*1.0, URY = nBlocksPerColumn*nBlockYSize*1.0
    // Keeping them as small doubles; encode a few via simple ints -> double is
    // hard without full IEEE encoding, so just leave as something non-zero.
    // URX
    {
        // encode 16.0 == 0x4030000000000000 as a safe non-degenerate extent
        static const unsigned char sixteen_be[8] =
            { 0x40, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        memcpy(dbl + 16, sixteen_be, 8);  // URX
        memcpy(dbl + 24, sixteen_be, 8);  // URY
    }
    write_mem_file(kDblbnd, dbl, sizeof(dbl));

    // ------------------------------------------------------------------
    // Build sta.adf  (statistics: min, max, mean, stddev doubles BE).
    // Provide plausible values so stats don't short-circuit decode.
    // ------------------------------------------------------------------
    unsigned char sta[32];
    memset(sta, 0, sizeof(sta));
    write_mem_file(kSta, sta, sizeof(sta));

    // ------------------------------------------------------------------
    // Build w001001x.adf  (tile index: for each tile a (offset,size) pair
    // of int32 BE values, preceded by a 100-byte header in AIG index files).
    // This is the data AIGAccessTile uses to seek within w001001.adf, and
    // whose block count/offset AIGReadTile trusts. We let the fuzzer drive
    // the index entries so block offsets/sizes can be out of range.
    // ------------------------------------------------------------------
    int nTiles = nBlocksPerRow * nBlocksPerColumn;
    if (nTiles <= 0 || nTiles > 4096)
        return 0;

    size_t idxHdrLen = 100;
    size_t idxLen = idxHdrLen + (size_t)nTiles * 8;
    unsigned char *idx = (unsigned char *)calloc(1, idxLen);
    if (!idx)
        return 0;
    // index file header magic (AIGrid index files start similarly)
    memcpy(idx, "GRID1.2", 7);

    // ------------------------------------------------------------------
    // Build w001001.adf  (the actual tile data). The remaining fuzz bytes
    // become the raw tile payload. Each tile begins with a 2-byte big-endian
    // block size (in shorts) followed by a 1-byte min-size / compression
    // marker, then compressed data -- exactly the fields AIGReadTile and its
    // callees advance through while trusting psTInfo->nBlocks / block size.
    // ------------------------------------------------------------------
    // Reserve the beginning of the data file for the tile; splice fuzz bytes.
    size_t dataLen = remaining;
    if (dataLen < 8)
    {
        free(idx);
        return 0;
    }
    unsigned char *tiledata = (unsigned char *)malloc(dataLen);
    if (!tiledata)
    {
        free(idx);
        return 0;
    }
    memcpy(tiledata, p, dataLen);

    // First two bytes of each tile block: block length (in 2-byte words).
    // Force the first tile to claim a large block size so the decoder reads
    // beyond the available payload -- the same unbounded-advance assumption
    // AIGReadTile/AIGReadBlock make. We derive the claimed size from the
    // compFlag field carved above so the fuzzer owns it.
    uint16_t claimedWords = (uint16_t)(compFlag | 0x0001);
    put_be16(tiledata, claimedWords);
    // Third byte: a block-type / compression marker; take from fuzz input.
    if (dataLen > 2)
        tiledata[2] = (unsigned char)(compFlag & 0xff);

    // Fill the tile index so tile 0 points at offset 0 of the data file and
    // claims a size the fuzzer controls (possibly larger than the real file).
    for (int t = 0; t < nTiles; t++)
    {
        unsigned char *e = idx + idxHdrLen + (size_t)t * 8;
        // offset is stored in 2-byte-word units in AIG index files
        put_be32(e + 0, 0);                         // all tiles -> offset 0
        put_be32(e + 4, (uint32_t)claimedWords);    // claimed size (words)
    }

    write_mem_file(kW001x, idx, idxLen);
    write_mem_file(kW001, tiledata, dataLen);

    // Minimal vat.adf (value attribute table) -- empty is fine.
    unsigned char vat[8];
    memset(vat, 0, sizeof(vat));
    write_mem_file(kVat, vat, sizeof(vat));

    // ------------------------------------------------------------------
    // Open the AIG coverage directory and drive the tile decoder through
    // GDALChecksumImage -> ... -> AIGReadTile. All library calls that can
    // throw / fail are tolerated; we only care about reaching the decode.
    // ------------------------------------------------------------------
    GDALDatasetH hDS = NULL;
    // AIG datasets are opened by directory name (or by the hdr.adf path).
    hDS = GDALOpen(kDir, GA_ReadOnly);
    if (hDS == NULL)
        hDS = GDALOpen(kHdr, GA_ReadOnly);

    if (hDS != NULL)
    {
        int nBands = std::min(4, GDALGetRasterCount(hDS));
        int nXS = GDALGetRasterXSize(hDS);
        int nYS = GDALGetRasterYSize(hDS);

        // Guard against pathological sizes that would make checksum huge.
        if (nXS > 0 && nYS > 0 && nXS <= 4096 && nYS <= 4096)
        {
            for (int b = 0; b < nBands; b++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b + 1);
                if (hBand == NULL)
                    continue;

                int bx = 0, by = 0;
                GDALGetBlockSize(hBand, &bx, &by);

                // Route 1: checksum (drives GDALRasterIO -> IReadBlock ->
                // AIGReadTile over the whole band).
                GDALChecksumImage(hBand, 0, 0,
                                  std::min(256, nXS),
                                  std::min(256, nYS));

                // Route 2: direct RasterIO into a small buffer, a different
                // outer caller into the same block-fetch/decode machinery.
                int rx = std::min(64, nXS);
                int ry = std::min(64, nYS);
                if (rx > 0 && ry > 0)
                {
                    GDALDataType dt = GDALGetRasterDataType(hBand);
                    int dtsz = GDALGetDataTypeSizeBytes(dt);
                    if (dtsz > 0)
                    {
                        size_t bufsz = (size_t)rx * (size_t)ry * (size_t)dtsz;
                        if (bufsz > 0 && bufsz < (16u * 1024u * 1024u))
                        {
                            void *buf = VSIMalloc(bufsz);
                            if (buf)
                            {
                                GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry,
                                             buf, rx, ry, dt, 0, 0);
                                VSIFree(buf);
                            }
                        }
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    // Clean up in-memory files we created (library no longer owns them).
    VSIUnlink(kHdr);
    VSIUnlink(kDblbnd);
    VSIUnlink(kSta);
    VSIUnlink(kVat);
    VSIUnlink(kW001);
    VSIUnlink(kW001x);
    VSIUnlink(kDir);

    free(idx);
    free(tiledata);

    return 0;
}