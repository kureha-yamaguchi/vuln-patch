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

// Big-endian store helpers (AIG files are big-endian)
static void put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)(v);
}
static void put16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)(v);
}
static void putdbl(unsigned char *p, double d) {
    // store big-endian IEEE double
    unsigned char tmp[8];
    memcpy(tmp, &d, 8);
    // assume little-endian host; reverse
    for (int i = 0; i < 8; i++) p[i] = tmp[7 - i];
}

static uint32_t rd32(const uint8_t *d, size_t size, size_t off) {
    if (off + 4 > size) return 0;
    return ((uint32_t)d[off] << 24) | ((uint32_t)d[off+1] << 16) |
           ((uint32_t)d[off+2] << 8) | (uint32_t)d[off+3];
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/vsimem/");
        inited = true;
    }

    // Need some minimum to carve controlling fields.
    if (size < 32)
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --------------------------------------------------------------
    // Carve the AIG geometry / block-layout controlling fields from
    // the fuzz input. These are the untrusted values AIGReadTile and
    // its callees trust: nBlocksPerRow, nBlocksPerColumn, nTilesPerRow,
    // block size, and the per-tile nBlocks / block map. Give the
    // fuzzer the full range (no clamp).
    // --------------------------------------------------------------
    // hdr.adf layout (as parsed by AIGReadHeader):
    //   offset 16: cell type (int32)
    //   offset 256: cell size x (double)
    //   offset 264: cell size y (double)
    //   offset 288: nBlocksPerRow (int32)
    //   offset 292: nBlocksPerColumn (int32)
    //   offset 296: nBlockXSize (int32)
    //   offset 304: nBlockYSize (int32)  (actually at 304 in AIG)
    // We build a 308+ byte header.

    uint32_t cellType     = rd32(data, size, 0) & 0xFF;      // keep in sane range of type codes
    uint32_t nBlocksPerRow = rd32(data, size, 4);
    uint32_t nBlocksPerCol = rd32(data, size, 8);
    uint32_t nBlockXSize   = rd32(data, size, 12);
    uint32_t nBlockYSize   = rd32(data, size, 16);
    uint32_t nTileBlocks   = rd32(data, size, 20); // number of blocks claimed by the tile index

    // Keep cell type to a value the driver understands so we proceed to IO.
    // AIG_CELLTYPE_INT=1, AIG_CELLTYPE_FLOAT=2
    uint32_t ctype = (cellType & 1) ? 1u : 2u;

    // Raster geometry must be reasonable enough to pass GDALOpen's checks
    // but the per-tile fields (nTileBlocks, block map) are left hostile so
    // AIGReadTile sees a mismatch (block index beyond map / huge nBlocks).
    // Bound dimensions modestly so the dataset is openable & checksummable.
    uint32_t bx = (nBlockXSize % 64) + 1;
    uint32_t by = (nBlockYSize % 64) + 1;
    uint32_t bpr = (nBlocksPerRow % 8) + 1;
    uint32_t bpc = (nBlocksPerCol % 8) + 1;

    // --------------------------------------------------------------
    // Build hdr.adf
    // --------------------------------------------------------------
    const size_t HDRSZ = 308;
    unsigned char *hdr = (unsigned char *)CPLCalloc(1, HDRSZ);
    // magic "GRID1.2" style not strictly required by AIGReadHeader; it
    // reads numeric fields at fixed offsets.
    memcpy(hdr, "GRID1.2\0", 8);
    put32(hdr + 16, ctype);                 // cell type
    putdbl(hdr + 256, 30.0);                // cell size x
    putdbl(hdr + 264, 30.0);                // cell size y
    put32(hdr + 288, bpr);                  // nBlocksPerRow
    put32(hdr + 292, bpc);                  // nBlocksPerColumn
    put32(hdr + 296, bx);                   // nBlockXSize
    put32(hdr + 304, by);                   // nBlockYSize

    // --------------------------------------------------------------
    // Build dblbnd.adf (bounds) : 4 doubles: xmin,ymin,xmax,ymax
    // --------------------------------------------------------------
    unsigned char dbl[32];
    putdbl(dbl + 0,  0.0);                  // xmin
    putdbl(dbl + 8,  0.0);                  // ymin
    putdbl(dbl + 16, 30.0 * bx * bpr);      // xmax
    putdbl(dbl + 24, 30.0 * by * bpc);      // ymax

    // --------------------------------------------------------------
    // Build sta.adf (statistics) : 4 doubles min,max,mean,stddev
    // --------------------------------------------------------------
    unsigned char sta[32];
    memset(sta, 0, sizeof(sta));
    putdbl(sta + 0, 0.0);
    putdbl(sta + 8, 255.0);
    putdbl(sta + 16, 128.0);
    putdbl(sta + 24, 1.0);

    // --------------------------------------------------------------
    // Build hdr for the tile data file index.
    // AIG tile layout: w001001x.adf is the block index (each entry is
    // an 8-byte record: 4-byte offset (in 2-byte units) + 4-byte size),
    // w001001.adf holds the actual block bytes. AIGAccessTile reads the
    // tile's hdr (TMM file / index). We assemble a minimal index whose
    // nBlocks field is derived from the fuzz input so that AIGReadTile's
    // "nBlockID >= psTInfo->nBlocks" and the block-map walk use hostile
    // counts.
    // --------------------------------------------------------------

    // The index file w001001x.adf begins with a 100-byte header; entries
    // follow at offset 100, each 8 bytes. We write a claimed count driven
    // by the fuzzer, then fill fewer actual entries than claimed (or point
    // them out of range), mirroring the "trust count from file" pattern.
    uint32_t claimed = nTileBlocks;               // fully hostile
    // produce a small real file; the number of entries actually present is
    // deliberately smaller than 'claimed' (which the header encodes).
    uint32_t realEntries = (claimed % 16);
    const size_t IDXHDR = 100;
    size_t idxSize = IDXHDR + (size_t)realEntries * 8;
    unsigned char *idx = (unsigned char *)CPLCalloc(1, idxSize ? idxSize : IDXHDR);
    if (!idxSize) idxSize = IDXHDR;
    // AIG magic for index files
    memcpy(idx, "GRID1.2\0", 8);
    // file size in 2-byte units at offset 24 (AIG convention)
    put32(idx + 24, (uint32_t)(idxSize / 2));

    // write entries: each (offset_in_2byte_units, size_in_bytes). Make
    // offsets/sizes come from fuzz bytes so block reads can run past the
    // data file.
    for (uint32_t e = 0; e < realEntries; e++) {
        size_t base = 24 + (size_t)e * 7;
        uint32_t off = rd32(data, size, base % (size > 4 ? size - 4 : 1));
        uint32_t sz  = rd32(data, size, (base + 4) % (size > 4 ? size - 4 : 1));
        put32(idx + IDXHDR + e * 8 + 0, off);
        put32(idx + IDXHDR + e * 8 + 4, sz);
    }

    // --------------------------------------------------------------
    // The actual tile data file w001001.adf : splice the trailing fuzz
    // bytes in directly so decoded block data is attacker-controlled.
    // --------------------------------------------------------------
    size_t payloadOff = 32;
    size_t payloadLen = (size > payloadOff) ? (size - payloadOff) : 0;
    unsigned char *w1 = (unsigned char *)CPLMalloc(100 + payloadLen + 16);
    memset(w1, 0, 100);
    memcpy(w1, "GRID1.2\0", 8);
    put32(w1 + 24, (uint32_t)((100 + payloadLen) / 2));
    if (payloadLen)
        memcpy(w1 + 100, data + payloadOff, payloadLen);
    size_t w1Size = 100 + payloadLen;

    // --------------------------------------------------------------
    // Materialise the coverage directory in /vsimem. AIG is opened on a
    // directory, so create a unique dir and place the .adf members.
    // --------------------------------------------------------------
    char dir[64];
    snprintf(dir, sizeof(dir), "/vsimem/aig_%d", (int)(size & 0xffff));

    char path[128];

    snprintf(path, sizeof(path), "%s/hdr.adf", dir);
    VSILFILE *f;
    f = VSIFileFromMemBuffer(path, hdr, HDRSZ, FALSE);
    if (f) VSIFCloseL(f);

    snprintf(path, sizeof(path), "%s/dblbnd.adf", dir);
    f = VSIFileFromMemBuffer(path, dbl, sizeof(dbl), FALSE);
    if (f) VSIFCloseL(f);

    snprintf(path, sizeof(path), "%s/sta.adf", dir);
    f = VSIFileFromMemBuffer(path, sta, sizeof(sta), FALSE);
    if (f) VSIFCloseL(f);

    snprintf(path, sizeof(path), "%s/w001001x.adf", dir);
    f = VSIFileFromMemBuffer(path, idx, idxSize, FALSE);
    if (f) VSIFCloseL(f);

    snprintf(path, sizeof(path), "%s/w001001.adf", dir);
    f = VSIFileFromMemBuffer(path, w1, w1Size, FALSE);
    if (f) VSIFCloseL(f);

    // Also a VAT file some drivers expect (optional, harmless).
    snprintf(path, sizeof(path), "%s/vat.adf", dir);
    unsigned char vat[32];
    memset(vat, 0, sizeof(vat));
    memcpy(vat, "GRID1.2\0", 8);
    f = VSIFileFromMemBuffer(path, vat, sizeof(vat), FALSE);
    if (f) VSIFCloseL(f);

    // --------------------------------------------------------------
    // Open the coverage via the AIG driver and drive IReadBlock through
    // GDALChecksumImage -> GDALRasterIO -> IRasterIO -> GetLockedBlockRef
    // -> AIGRasterBand::IReadBlock -> AIGReadTile. This is the NEW route:
    // the parallel tile reader, not the MRF/LERC path.
    // --------------------------------------------------------------
    GDALDatasetH hDS = GDALOpen(dir, GA_ReadOnly);
    if (hDS) {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0) {
            int xs = GDALGetRasterXSize(hDS);
            int ys = GDALGetRasterYSize(hDS);
            if (xs > 0 && ys > 0 && xs <= 4096 && ys <= 4096) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
                if (hBand) {
                    // Primary driver: block reads via checksum.
                    GDALChecksumImage(hBand, 0, 0,
                                      xs < 1024 ? xs : 1024,
                                      ys < 1024 ? ys : 1024);

                    // Secondary route not used by prior harnesses: a direct
                    // RasterIO over the whole band forces GetLockedBlockRef
                    // across every block (full tile-map walk), stressing the
                    // AIGReadTile "beyond end of block map" / illegal-block
                    // branches with the hostile per-tile counts.
                    size_t nPix = (size_t)xs * (size_t)ys;
                    if (nPix <= (size_t)(4 * 1024 * 1024)) {
                        void *buf = VSIMalloc(nPix * sizeof(int));
                        if (buf) {
                            GDALRasterIO(hBand, GF_Read, 0, 0, xs, ys,
                                         buf, xs, ys, GDT_Int32, 0, 0);
                            VSIFree(buf);
                        }
                    }
                }
            }
        }
        GDALClose(hDS);
    }

    // Clean up the vsimem members so repeated runs don't accumulate.
    snprintf(path, sizeof(path), "%s/hdr.adf", dir);       VSIUnlink(path);
    snprintf(path, sizeof(path), "%s/dblbnd.adf", dir);    VSIUnlink(path);
    snprintf(path, sizeof(path), "%s/sta.adf", dir);       VSIUnlink(path);
    snprintf(path, sizeof(path), "%s/w001001x.adf", dir);  VSIUnlink(path);
    snprintf(path, sizeof(path), "%s/w001001.adf", dir);   VSIUnlink(path);
    snprintf(path, sizeof(path), "%s/vat.adf", dir);       VSIUnlink(path);

    CPLFree(hdr);
    CPLFree(idx);
    CPLFree(w1);

    CPLPopErrorHandler();
    return 0;
}