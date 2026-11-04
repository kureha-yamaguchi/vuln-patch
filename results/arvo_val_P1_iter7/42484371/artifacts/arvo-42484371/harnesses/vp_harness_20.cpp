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

static void ensure_init()
{
    static bool inited = false;
    if( !inited )
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        inited = true;
    }
}

// Build a minimal AIG coverage in a vsimem directory, splicing fuzz bytes
// into the header geometry fields and into the w001001.adf tile/block map.
// The AIG driver reads hdr.adf (big-endian header with tile/block geometry)
// and w001001.adf (block index + compressed tile data). We let the fuzzer
// own the geometry and block map so AIGReadTile sees hostile nBlocks /
// block-size values -- the same "trust count from file" pattern as LERC.
static void put_be32(unsigned char* p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)(v);
}

static void run_aig_route(const uint8_t *data, size_t size)
{
    // Need some bytes to carve geometry from.
    if( size < 16 )
        return;

    const char* dir = "/vsimem/aigcov";
    // Clean up any previous run's files.
    VSIUnlink("/vsimem/aigcov/hdr.adf");
    VSIUnlink("/vsimem/aigcov/w001001x.adf");
    VSIUnlink("/vsimem/aigcov/w001001.adf");
    VSIUnlink("/vsimem/aigcov/dblbnd.adf");
    VSIUnlink("/vsimem/aigcov/sta.adf");
    VSIUnlink("/vsimem/aigcov/vat.adf");

    VSIMkdir(dir, 0755);

    // ---- hdr.adf (ESRI AIG header, 308 bytes, big-endian fields) ----
    // Layout (offsets as used by AIG driver):
    //   0:  "GRID1.2 " magic (8 bytes)
    //   256: cell type (int32)
    //   272: pixel size x (double)
    //   280: pixel size y (double)
    //   288: nBlocksPerRow (int32)      <- carve from fuzz
    //   292: nBlocksPerColumn (int32)   <- carve from fuzz
    //   296: nBlockXSize (int32)        <- carve from fuzz
    //   300: nBlockYSize (int32)        <- carve from fuzz
    unsigned char hdr[308];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, "GRID1.2 ", 8);

    // cell type 1 == int coverage (keeps parsing simple)
    put_be32(hdr + 256, 1);

    // pixel sizes: write a sane double (1.0). Encode big-endian double for 1.0.
    // 1.0 == 0x3FF0000000000000
    hdr[272] = 0x3F; hdr[273] = 0xF0;
    hdr[280] = 0x3F; hdr[281] = 0xF0;

    // Carve geometry fields from fuzz input. Give the fuzzer the full range
    // but keep things small enough that the checksum loop actually runs.
    uint32_t bpr = (uint32_t)data[0] % 8 + 1;        // blocks per row (tile)
    uint32_t bpc = (uint32_t)data[1] % 8 + 1;        // blocks per column (tile)
    uint32_t bxs = (uint32_t)data[2] % 64 + 1;       // block x size (cells)
    uint32_t bys = (uint32_t)data[3] % 64 + 1;       // block y size (cells)
    put_be32(hdr + 288, bpr);
    put_be32(hdr + 292, bpc);
    put_be32(hdr + 296, bxs);
    put_be32(hdr + 300, bys);

    VSILFILE* fph = VSIFileFromMemBuffer("/vsimem/aigcov/hdr.adf",
        reinterpret_cast<GByte*>(CPLMalloc(sizeof(hdr))), sizeof(hdr), TRUE);
    if( fph )
    {
        VSIFWriteL(hdr, 1, sizeof(hdr), fph);
        VSIFCloseL(fph);
    }
    // VSIFileFromMemBuffer with our own malloc'd buffer: simpler to just write.
    // Overwrite properly: create empty then write.
    {
        VSILFILE* f = VSIFOpenL("/vsimem/aigcov/hdr.adf", "wb");
        if( f )
        {
            VSIFWriteL(hdr, 1, sizeof(hdr), f);
            VSIFCloseL(f);
        }
    }

    // ---- dblbnd.adf : bounds (4 big-endian doubles). Keep small valid box ----
    {
        unsigned char db[32];
        memset(db, 0, sizeof(db));
        // xmin=0, ymin=0, xmax, ymax as doubles. Leave mostly zero; set a
        // small positive xmax/ymax so the raster has non-zero extent.
        db[16] = 0x40; db[17] = 0x30; // xmax ~ 16.0
        db[24] = 0x40; db[25] = 0x30; // ymax ~ 16.0
        VSILFILE* f = VSIFOpenL("/vsimem/aigcov/dblbnd.adf", "wb");
        if( f ) { VSIFWriteL(db, 1, sizeof(db), f); VSIFCloseL(f); }
    }

    // ---- sta.adf : statistics (min,max,mean,stddev doubles). Keep zero/one --
    {
        unsigned char st[32];
        memset(st, 0, sizeof(st));
        st[8] = 0x40; st[9] = 0x30; // max ~ 16.0
        VSILFILE* f = VSIFOpenL("/vsimem/aigcov/sta.adf", "wb");
        if( f ) { VSIFWriteL(st, 1, sizeof(st), f); VSIFCloseL(f); }
    }

    // ---- w001001x.adf : tile index. Each entry: offset(int32), size(int32) --
    // One tile. The driver reads a 100-byte header then index entries.
    // Keep it minimal: header + one entry pointing at start of w001001.adf.
    {
        unsigned char idx[108];
        memset(idx, 0, sizeof(idx));
        // magic for index files; AIG uses a known header. Leave as the fuzzer
        // can mutate, but seed offset/size. Entry at offset 100.
        put_be32(idx + 100, 50);   // offset (in 2-byte words) into tile file
        put_be32(idx + 104, 0);    // size of tile (words) -> carved below
        // carve the tile size from fuzz bytes so AIGReadTile's nBlocks logic
        // sees a hostile count.
        uint32_t tileWords = (uint32_t)data[4] | ((uint32_t)data[5] << 8);
        put_be32(idx + 104, tileWords);
        VSILFILE* f = VSIFOpenL("/vsimem/aigcov/w001001x.adf", "wb");
        if( f ) { VSIFWriteL(idx, 1, sizeof(idx), f); VSIFCloseL(f); }
    }

    // ---- w001001.adf : tile data + block map. Fill from the fuzz payload ---
    // The block map and compressed tile bytes come straight from the fuzzer.
    {
        // 100-byte header area then the fuzzer-owned payload (block count,
        // block sizes, compressed data). This is where "nBlocks" and per-block
        // lengths come from the file -- the H7 unbounded-count assumption.
        size_t payload = size;
        size_t total = 100 + payload;
        unsigned char* buf = (unsigned char*)CPLMalloc(total);
        memset(buf, 0, 100);
        memcpy(buf + 100, data, payload);
        VSILFILE* f = VSIFOpenL("/vsimem/aigcov/w001001.adf", "wb");
        if( f ) { VSIFWriteL(buf, 1, total, f); VSIFCloseL(f); }
        CPLFree(buf);
    }

    // Drive the AIG route: open the coverage directory, checksum all bands.
    // This exercises IReadBlock -> AIGReadTile with fuzzer-controlled geometry
    // and block map -- the parallel "trust count from file" site (H7).
    GDALDatasetH hDS = GDALOpen(dir, GA_ReadOnly);
    if( hDS )
    {
        const int nBands = std::min(4, GDALGetRasterCount(hDS));
        for( int i = 0; i < nBands; i++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if( !hBand )
                continue;
            GDALChecksumImage(hBand, 0, 0,
                std::min(256, GDALGetRasterXSize(hDS)),
                std::min(256, GDALGetRasterYSize(hDS)));
        }
        GDALClose(hDS);
    }

    // Also try opening the single tile file directly, another AIG entry form.
    GDALDatasetH hDS2 = GDALOpen("/vsimem/aigcov/w001001.adf", GA_ReadOnly);
    if( hDS2 )
    {
        const int nBands = std::min(2, GDALGetRasterCount(hDS2));
        for( int i = 0; i < nBands; i++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS2, i + 1);
            if( !hBand )
                continue;
            GDALChecksumImage(hBand, 0, 0,
                std::min(256, GDALGetRasterXSize(hDS2)),
                std::min(256, GDALGetRasterYSize(hDS2)));
        }
        GDALClose(hDS2);
    }
}

// Anchored route: identical byte-to-API mapping as the reference harness.
// The raw fuzz bytes are the dataset; GDALOpen + GDALChecksumImage drive the
// MRF/LERC decode path that the PoC was shaped for.
static void run_mrf_route(const uint8_t *data, size_t size)
{
    const char* fname = "/vsimem/test";
    VSILFILE* fp = VSIFileFromMemBuffer(fname,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(fname, GA_ReadOnly);
    if( hDS )
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        bool bDoCheckSum = true;
        if( nBands > 0 )
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);
            if( nBlockYSize == 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize )
                bDoCheckSum = false;
        }
        if( bDoCheckSum )
        {
            for( int i = 0; i < nBands; i++ )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                GDALChecksumImage(hBand, 0, 0,
                    std::min(1024, GDALGetRasterXSize(hDS)),
                    std::min(1024, GDALGetRasterYSize(hDS)));
            }
        }
        GDALClose(hDS);
    }
    VSIUnlink(fname);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    // 1) NEW ROUTE: drive the same fuzz bytes through the AIG container so the
    //    fuzzer explores AIGReadTile (H7) with hostile geometry/block-map. On
    //    the fixed LERC build this whole route runs and keeps exploring.
    run_aig_route(data, size);

    // 2) ANCHOR: feed the raw bytes to the MRF/LERC path exactly as the
    //    reference harness does, reproducing the recorded PoC crash path.
    run_mrf_route(data, size);

    return 0;
}